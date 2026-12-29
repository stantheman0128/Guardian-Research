"""Desktop job placement, adoption, process priority sweeping, and session lifecycle mixin."""
import ctypes
import hashlib
import math
import os
import time
import traceback
import uuid

from . import backpressure_protocol as BP
from . import providers as PV
from . import winjob as wj
from .daemon_state import (
    IDLE_SESSION_TTL_S,
    MAX_SESSIONS,
    Adopted,
    Session,
    _desktop_fast_hosts,
    _interactive_exempt_reason,
    _set_process_priority,
    desktop_sweep,
    is_protected_utility,
    process_birth,
    sweep_targets,
    taken_reason,
)

_UNSET = object()


def _birth_of_handle(handle):
    if not handle:
        return None
    try:
        b = wj._process_birth(handle)
        return b if isinstance(b, int) and not isinstance(b, bool) else None
    except (OSError, TypeError, ValueError, ctypes.ArgumentError):
        return None


def _birth_lineage_ok(root_pid, pid, table, birth_cache=None):
    """Reject Windows PID-reuse chains where any parent was born at/after its supposed child."""
    if pid not in table or root_pid not in table:
        return False
    cache = {} if birth_cache is None else birth_cache

    def birth_of(p):
        if p not in cache:
            cache[p] = process_birth(p)
        return cache[p]

    edges = []
    cur = pid
    seen = set()
    reached = False
    for _ in range(64):
        if cur == root_pid:
            reached = True
            break
        if cur in seen or cur not in table:
            break
        seen.add(cur)
        parent = table[cur][0]
        if parent not in table:
            break
        edges.append((cur, parent))
        cur = parent
    if not reached:
        return False

    root_b = birth_of(root_pid)
    for child, parent in edges:
        cb, pb = birth_of(child), birth_of(parent)
        if isinstance(pb, int):
            if cb is None:
                return False
            if isinstance(cb, int) and pb > cb:
                return False
        if isinstance(root_b, int) and isinstance(cb, int) and root_b > cb:
            return False
    return True


class DesktopMixin:
    """Mixin encapsulating CLI adoption, desktop/nested job management, H1 fallback, and priority sweeps."""

    # ---- H1 per-process fallback for WinError-5 desktop commands --------------------------------------------
    def _prune_h1_demoted(self, table=None):
        demoted = getattr(self, "_mr_h1_demoted", None)
        if not demoted:
            stats = getattr(self, "_mr_h1_stats", None)
            if stats is not None:
                stats["active_pids"] = 0
            return
        if table is None:
            table = wj.process_table()
        if not table:
            return
        for pid, info in list(demoted.items()):
            cur = table.get(pid)
            if cur is None or cur[1].lower() != info["image"].lower():
                demoted.pop(pid, None)
        stats = getattr(self, "_mr_h1_stats", None)
        if stats is not None:
            stats["active_pids"] = len(demoted)

    def _restore_h1_demoted(self, table=None):
        """Restore H1-demoted desktop fallback processes to normal CPU, I/O, and memory priority."""
        demoted = getattr(self, "_mr_h1_demoted", None)
        if not demoted:
            stats = getattr(self, "_mr_h1_stats", None)
            if stats is not None:
                stats["active_pids"] = 0
            return 0
        if table is None:
            table = wj.process_table()
        if not table:
            # Snapshot failure must not wipe tracking entries that still need restoration.
            return 0
        restored = 0
        for pid, info in list(demoted.items()):
            cur = table.get(pid)
            if cur is None or cur[1].lower() != info["image"].lower():
                continue
            birth = info.get("birth")
            if birth is not None:
                h = wj.open_waitable(pid)
                if not h:
                    continue
                try:
                    if wj.has_exited(h) or wj._process_birth(h) != birth:
                        continue
                except OSError:
                    continue
                finally:
                    wj.CloseHandle(h)
            if info.get("prio_applied"):
                _set_process_priority(pid, "normal")
            if info.get("io_applied"):
                wj.set_io_priority(pid, "normal")
            if info.get("mem_applied"):
                wj.set_memory_priority(pid, "normal")
            restored += 1
        demoted.clear()
        stats = getattr(self, "_mr_h1_stats", None)
        if stats is not None:
            stats["active_pids"] = 0
        return restored

    def _apply_desktop_h1_fallback(self, key, pid, image, table, assign_err):
        """H1 fallback for WinError-5 refused desktop agent commands: lower CPU/IO/mem priority with readback."""
        if not hasattr(self, "_mr_h1_demoted") or self._mr_h1_demoted is None:
            self._mr_h1_demoted = {}
        if not hasattr(self, "_mr_h1_stats") or self._mr_h1_stats is None:
            self._mr_h1_stats = {"attempts": 0, "applied": 0, "clamped": 0, "active_pids": 0}
        self._mr_h1_stats["attempts"] += 1
        own = self.own_pids() | set(wj.ancestors(os.getpid(), table))
        birth_cache = {pid: process_birth(pid)}
        desc = [
            p for p in desktop_sweep(pid, table, wj.image_path, own)
            if _birth_lineage_ok(pid, p, table, birth_cache)
        ]
        targets = [pid] + [p for p in desc if p != pid]
        prio_ok = io_ok = mem_ok = False
        demoted_count = 0
        for p in targets:
            p_prio = bool(_set_process_priority(p, self.pool_priority))
            p_io = bool(wj.set_io_priority(p, self.agent_io))
            p_mem = bool(wj.set_memory_priority(p, self.agent_memory))
            if p == pid:
                prio_ok, io_ok, mem_ok = p_prio, p_io, p_mem
            if p_prio or p_io or p_mem:
                birth = birth_cache.get(p)
                if birth is None:
                    birth = process_birth(p)
                self._mr_h1_demoted[p] = {
                    "image": table.get(p, (0, image))[1],
                    "birth": birth,
                    "prio_applied": p_prio,
                    "io_applied": p_io,
                    "mem_applied": p_mem,
                }
                demoted_count += 1
        rb_prio = wj.priority_class(pid)
        rb_io = wj.io_priority(pid)
        clamped_by_outer_job = (self.pool_priority != "normal" and rb_prio == "normal")
        if pid in self._mr_h1_demoted:
            self._mr_h1_demoted[pid]["clamped"] = clamped_by_outer_job
        if clamped_by_outer_job:
            self._mr_h1_stats["clamped"] += 1
        if demoted_count > 0:
            self._mr_h1_stats["applied"] += 1
        self._mr_h1_stats["active_pids"] = len(self._mr_h1_demoted)
        readback = {
            "priority": rb_prio,
            "io": rb_io,
            "clamped_by_outer_job": clamped_by_outer_job,
            "prio_applied": prio_ok,
            "io_applied": io_ok,
            "mem_applied": mem_ok,
            "demoted_pids": demoted_count,
        }
        why = (
            f"H1 per-process fallback on {image} (+{max(0, len(targets) - 1)} descendants): "
            f"prio={rb_prio or '?'}, io={rb_io or '?'}"
            + (" (clamped by outer job LIMIT_PRIORITY_CLASS=normal)" if clamped_by_outer_job else "")
        )
        self.decide(
            "desktop_fallback_h1", key,
            requested={"pid": pid, "image": image, "targets": len(targets),
                       "priority": self.pool_priority, "io": self.agent_io, "memory": self.agent_memory},
            readback=readback, error=assign_err, reason=why, policy_version=self._active_policy_version(),
        )
        return readback

    # ---- adopting a CLI that is already running --------------------------------------------------------------
    def own_pids(self):
        own = {os.getpid()}
        if self.probe_proc:
            own.add(self.probe_proc.pid)
        if getattr(self, "deadman", None) is not None and self.deadman.pid:
            own.add(self.deadman.pid)
        return own

    def own_or_parent(self, pid, table):
        return pid in self.own_pids() or pid in wj.ancestors(os.getpid(), table)

    def adopt_refusal(self, pid, table):
        if self.own_or_parent(pid, table):
            return "that process is the Guardian daemon or one of its parents"
        app = PV.app_among(pid, table, wj.image_path)
        if app:
            return f"the {app} is the process or one of its parents, and Guardian never puts the apps in a job"
        why_ex = _interactive_exempt_reason(pid, table, wj.image_path)
        if why_ex:
            return why_ex
        return None

    def assign_chain(self, pid, chain):
        """Outer job first, skipping jobs the process is already in, so the nesting matches spawn_in_jobs."""
        try:
            for j in chain:
                if not wj.in_job(pid, j.h):
                    j.assign(pid)
        except OSError as e:
            return str(e)
        return None

    def adopt(self, pid, provider, name, cls="normal", via="hook", skip=()):
        """Put a running CLI and its children into a session job, pinning pid's handle before assignment."""
        table = wj.process_table()
        if pid not in table:
            return {"ok": False, "state": "refused", "reason": f"process {pid} is not running"}
        image = table[pid][1]
        handle = wj.open_waitable(pid)
        if not handle:
            return {"ok": False, "state": "refused", "reason": f"process {pid} exited before pinning"}
        keep_handle = False
        try:
            birth = _birth_of_handle(handle)
            if birth is not None and wj.has_exited(handle):
                return {"ok": False, "state": "refused", "reason": f"process {pid} exited before adoption"}
            why = self.adopt_refusal(pid, table)
            if why:
                self.decide("adopt_refused", f"{provider}/{name}", requested={"pid": pid, "image": image, "via": via},
                            reason=why)
                return {"ok": False, "state": "refused", "reason": why}
            with self.lock:
                holder = next((x for x in self.sessions.values() if wj.in_job(pid, x.job.h)), None)
                if holder or wj.in_job(pid, self.root.h):
                    key = holder.key if holder else "?"
                    chain = [holder.job] if holder and holder.desktop else \
                        [self.root, self.providers[holder.provider]["job"], holder.job] if holder else [self.root]
                    late = [p for p in sweep_targets(wj.descendants(pid, table)[1:], table, wj.image_path,
                                                     self.own_pids(), skip)
                            if not wj.in_job(p, chain[-1].h) and not self.assign_chain(p, chain)]
                    return {"ok": True, "state": "already", "session": key, "pid": pid, "swept": len(late),
                            "nested": bool(holder and holder.nested), "coverage": self.coverage_of(pid, holder),
                            "reason": f"already in Guardian session {key}"}
                fresh = f"{provider}/{name}" not in self.sessions
                try:
                    s = self.session(provider, name, cls)
                except wj.JobTaken as e:
                    return {"ok": False, "state": "refused", "pid": pid, "reason": taken_reason(e)}
                if s.desktop:
                    why = (f"session {s.key} already holds another CLI in a {'nested' if s.nested else 'desktop'} job "
                           f"outside AllAgents, and this one cannot join it; start it with gagent/srun instead")
                    self.decide("adopt_refused", s.key, requested={"pid": pid, "image": image, "via": via}, reason=why)
                    return {"ok": False, "state": "refused", "pid": pid, "reason": why}
                # Re-verify pinned process identity before irreversible job assignment.
                if birth is not None and (wj.has_exited(handle) or _birth_of_handle(handle) != birth):
                    if fresh:
                        self.sessions.pop(s.key).job.close()
                    return {"ok": False, "state": "refused", "pid": pid, "reason": "process changed before assignment"}
                chain = [self.root, self.providers[provider]["job"], s.job]
                first = wj.in_job(pid) and not self.root.accounting()["total"]
                err = "AllAgents has never held a process" if first else self.assign_chain(pid, chain)
                entered_root = bool(wj.in_job(pid, self.root.h)) if err else False
                if err and entered_root:
                    # Windows cannot remove a process from AllAgents once entered; report partial honestly and track.
                    coverage = self.coverage_of(pid, s)
                    run = Adopted(uuid.uuid4().hex[:12], s, pid, handle, f"{image} (adopted)", coverage)
                    keep_handle = True
                    self.live[run.run_id] = run
                    self.adopted[pid] = run
                    s.live_runs += 1
                    s.t_last = time.time()
                    why = f"entered AllAgents but failed inner job assignment ({err})"
                    self.decide("adopt_failed", s.key, requested={"pid": pid, "image": image, "via": via},
                                error=err, readback={"coverage": coverage}, reason=why)
                    return {"ok": False, "state": "partial", "session": s.key, "pid": pid,
                            "coverage": coverage, "reason": why}
                if err and fresh:
                    self.sessions.pop(s.key).job.close()
                if err and fresh and "OpenProcess" not in err and not name.startswith("desk-") \
                        and not wj.in_job(pid, self.root.h):
                    try:
                        s = self.nest(pid, provider, name, cls)
                        err, chain = None, [s.job]
                    except wj.JobTaken as e:
                        return {"ok": False, "state": "refused", "pid": pid, "reason": taken_reason(e)}
                    except OSError as e:
                        err += f"; a nested job refused it too: {e}"
                if err:
                    why = ("Guardian cannot open the process (another user's, or protected)" if "OpenProcess" in err
                           else "the CLI is in a job outside Guardian's tree; start it with gagent/srun instead")
                    self.decide("adopt_failed", s.key, requested={"pid": pid, "image": image, "via": via}, error=err,
                                reason=why)
                    return {"ok": False, "state": "refused", "pid": pid, "reason": f"{why} ({err})"}
                failed, moved = [], 1
                for p in sweep_targets(wj.descendants(pid, table)[1:], table, wj.image_path, self.own_pids(), skip):
                    e = self.assign_chain(p, chain)
                    if e:
                        failed.append({"pid": p, "image": table[p][1], "error": e})
                    else:
                        moved += 1
                coverage = self.coverage_of(pid, s)
                run = Adopted(uuid.uuid4().hex[:12], s, pid, handle, f"{image} (adopted)", coverage)
                keep_handle = True
                self.live[run.run_id] = run
                self.adopted[pid] = run
                s.live_runs += 1
                s.t_last = time.time()
                self.ledger.run_requested({"run_id": run.run_id, "provider": provider, "session": name, "cls": s.cls,
                                           "fingerprint": hashlib.sha1(f"{provider}|adopt".encode()).hexdigest()[:16],
                                           "label": run.label, "est_gib": 0.0, "est_source": "adopted",
                                           "unprofiled": False, "t_request": time.time(), "coverage": coverage})
                self.ledger.run_update(run.run_id, state="running", t_start=time.time(), pid=pid)
                state = "partial" if failed else "adopted"
                reason = f"{image} and {moved - 1} child processes joined " + \
                    ("a nested job under the CLI's own job, capped outside AllAgents" if s.nested else "the session job")
                self.decide("adopt", s.key, requested={"pid": pid, "image": image, "via": via},
                            readback={"processes": moved, "failed": failed[:5], "coverage": coverage}, reason=reason)
                return {"ok": True, "state": state, "session": s.key, "pid": pid, "run_id": run.run_id,
                        "processes": moved, "failed": failed[:5], "coverage": coverage, "nested": s.nested,
                        "reason": reason}
        finally:
            if not keep_handle and handle:
                wj.CloseHandle(handle)

    def nest(self, pid, provider, name, cls):
        """A session for a hook-adopted CLI that sits in a job of its own (nested outside AllAgents)."""
        key = f"{provider}/{name}"
        try:
            job = wj.Job.create(self.jobname("d", provider, name))
        except wj.JobTaken as e:
            self.decide("session_refused", key, readback={"pids": e.pids}, error=str(e), reason=taken_reason(e))
            raise
        try:
            job.assign(pid)
        except OSError:
            job.close()
            raise
        s = self.sessions[key] = Session(provider, name, cls, job)
        s.desktop = s.nested = True
        try:
            budget = self._current_desktop_budget()
            if s.cls != "exempt" and self._is_active_mr() and getattr(self, "_mr_pool_cap_cores", None) is not None:
                self._mr_session_caps[key] = budget
                self._mr_abs_base_caps[key] = budget
            if self.control:
                job.set_limits(priority=self.pool_priority)
            if self.mask:
                wj.set_job_affinity(job, self.mask)
            self.apply_session(s, self.desktop_want(s, None, budget), budget)
            if self.control and self.reserve_engaged:
                self.apply_reserve(getattr(self.sample, "commit_headroom_gib", None))
        except OSError as e:
            self.log(f"nested job limits for {key} failed: {e}")
        self.log(f"session {key} class {cls} nested under the CLI's own job")
        return s

    def whereis(self, pid):
        """Which Guardian session job holds pid; queried by guardian-whereami.py and provider check."""
        with self.lock:
            holder = next((x for x in self.sessions.values() if wj.in_job(pid, x.job.h)), None)
            outside = bool(holder and holder.desktop)
            nested = bool(holder and holder.nested)
            return {"pid": pid, "in_guardian": bool(wj.in_job(pid, self.root.h)) or outside,
                    "in_any_job": wj.in_job(pid), "session": holder.key if holder else None,
                    "desktop": outside and not nested, "nested": nested, "priority": wj.priority_class(pid),
                    "adopted": pid in self.adopted, "instance": self.instance,
                    "budget": self.budget_of(holder) if holder else None}

    def budget_of(self, s):
        """Current budget reported to session s via adopt hook --context and guardian-status.py."""
        smp = getattr(self, "sample", None)
        active_mr = self._is_active_mr()
        mr_pool = self.active_pool_cap_cores() if active_mr else None
        if active_mr:
            pool_cap_cores = round(float(self.world) if mr_pool is None else mr_pool, 2)
            cap_cores = self._mr_session_caps.get(s.key)
        else:
            pool_cap_cores = round(self.effective_cap() / 100 * self.world, 2)
            cap_cores = self.alloc.caps.get(s.key)
        hold = bool(getattr(self, "hold", False))
        out = {"key": s.key, "cls": s.cls, "cap_cores": cap_cores,
               "pool_cap_cores": pool_cap_cores, "world_cpus": self.world,
               "control": self.control, "priority": self.pool_priority,
               "io": self.agent_io if self.control else "normal", "io_configured": self.agent_io,
               "admission_open": self.cap.admission_open and not hold,
               "admission_reason": "HELD_BY_USER" if hold else self.cap.admission_reason,
               "queued": sum(1 for r in self.queue if r.session is s),
               "paused": s.paused or self.ladder_paused(s.key) or s.key in getattr(self, "_mr_paused_keys", ()),
               "memory_rung": self.mem.rung,
               "memory_pressure": self.mem.since is not None,
               "available_gib": round(smp.available_gib, 1) if smp and smp.available_gib is not None else None,
               "exempt_left_s": max(0, round(s.exempt_until - time.time())) if s.cls == "exempt" else None,
               "policy_engine": getattr(self, "policy_engine", "policy7"),
               "shadow_mode": bool(getattr(self, "shadow_mode", False))}
        bp = self.backpressure(session=s) if hasattr(self, "backpressure") else None
        if bp is not None:
            out["backpressure"] = bp.to_dict()
        elif active_mr and getattr(self, "_mr_last_dec", None) is not None:
            out["backpressure"] = BP.translate_backpressure(
                self._mr_last_dec, plan=self._mr_last_plan, abs_actuator=self._abs_act
            ).to_dict()
        return out

    def coverage_of(self, pid, s):
        if s and s.desktop:
            return (f"enforced ({'nested' if s.nested else 'desktop'} job)" if wj.in_job(pid, s.job.h) else
                    "partial") + f", priority {wj.priority_class(pid)}"
        in_root, in_session = wj.in_job(pid, self.root.h), bool(s) and wj.in_job(pid, s.job.h)
        return ("enforced" if in_root and in_session else "partial") + f", priority {wj.priority_class(pid)}"

    def end_adopted(self, r, why=None):
        self.live.pop(r.run_id, None)
        self.adopted.pop(r.pid, None)
        r.session.live_runs -= 1
        wj.CloseHandle(r.handle)
        r.state = "done"
        self.ledger.run_update(r.run_id, state="done", t_end=time.time(), reason=why or "the adopted CLI exited")
        self.log(f"{r.label} pid {r.pid} ({r.session.key}): {why}" if why else
                 f"adopted {r.label} pid {r.pid} ({r.session.key}) exited")

    # ---- desktop jobs ----------------------------------------------------------------------------------------
    def _is_desktop_skipped(self, pid, table):
        if pid not in self.desktop_skip:
            return False
        births = getattr(self, "_desktop_skip_birth", None)
        if not births or pid not in births:
            return True
        cur = process_birth(pid)
        if cur is not None and births[pid] is not None and cur != births[pid]:
            self.desktop_skip.discard(pid)
            births.pop(pid, None)
            return False
        return True

    def _mark_desktop_skip(self, pid, birth=_UNSET):
        self.desktop_skip.add(pid)
        births = getattr(self, "_desktop_skip_birth", None)
        if births is None:
            births = self._desktop_skip_birth = {}
        b = process_birth(pid) if birth is _UNSET else birth
        if b is not None:
            births[pid] = b

    def desktop_loop(self):
        reader, hosts, seen, orphan_checked = wj.DesktopChildStarts(), set(), {}, {}
        while True:
            try:
                if self.wait_for_desktop_scan(reader, hosts, seen):
                    return
                if not self.desktop_on:
                    hosts.clear()
                    seen.clear()
                    orphan_checked.clear()
                    with self.lock:
                        self.drop_ended()
                    continue
                table = wj.process_table()
                if not table:
                    continue
                with self.lock:
                    self._prune_h1_demoted(table)
                hosts = _desktop_fast_hosts(table, wj.image_path)
                targets = PV.desktop_targets(table, wj.image_path)
                with self.lock:
                    inside = set(self.desktop_skip)
                    try:
                        root_pids = set(self.root.pids())
                    except OSError:
                        root_pids = set()
                    for s in [x for x in self.sessions.values() if x.desktop]:
                        try:
                            inside.update(s.job.pids())
                        except OSError:
                            pass
                marked = {}
                commands = PV.agent_commands(table, wj.image_path, wj.environment, inside | {p for p, _ in targets},
                                             marked_apps=marked)
                orphan_checked = {p: b for p, b in orphan_checked.items() if p in table}
                orphan_inside = inside | root_pids | {p for p, _ in targets}
                orphan_candidates, orphan_births = [], {}
                for p, (pp, _) in table.items():
                    if p <= 4 or pp in table or p in orphan_inside:
                        continue
                    b = process_birth(p)
                    if p in orphan_checked and orphan_checked[p] == b:
                        continue
                    orphan_candidates.append(p)
                    orphan_births[p] = b
                orphans = (
                    PV.orphaned_agent_commands(table, wj.image_path, wj.environment, orphan_inside,
                                               candidates=orphan_candidates)
                    if orphan_candidates else ()
                )
                orphan_hit = {p for p, _, _ in orphans}
                for p in orphan_candidates:
                    if p not in orphan_hit:
                        orphan_checked[p] = orphan_births[p]
                with self.lock:
                    if self.desktop_on:
                        self.desktop_once(table, targets, commands, orphans)
                    for pid in sorted(marked.keys() - self.marked_apps):
                        self.log(f"{table[pid][1]} pid {pid} " + (
                            "carries the agent mark itself, so every process under it has it" if marked[pid] else
                            "has an environment Guardian cannot read, so its mark is unknown") +
                            ": its agent commands stay out of desktop jobs")
                    self.marked_apps = (self.marked_apps & set(table)) | marked.keys()
            except Exception:
                self.log("desktop poll failed: " + traceback.format_exc(limit=3).replace("\n", " | "))

    def wait_for_desktop_scan(self, reader, hosts, seen):
        if not hosts or not self.desktop_on:
            return self.stop.wait(2.0)
        deadline = time.monotonic() + 2.0
        while (remaining := deadline - time.monotonic()) > 0:
            if self.stop.wait(min(0.1, remaining)):
                return True
            if not self.desktop_on:
                break
            current = reader(hosts)
            if current is None:
                return self.stop.wait(max(0.0, deadline - time.monotonic()))
            new = [p for p, identity in current.items() if seen.get(p) != identity]
            seen.clear()
            seen.update(current)
            if not new:
                continue
            table = wj.process_table()
            if not table:
                continue
            commands = PV.agent_commands(table, wj.image_path, wj.environment, candidates=new)
            commands = [c for c in commands if c[1] in ("antigravity", "codex") and table[c[0]][0] in hosts]
            if commands:
                with self.lock:
                    if self.desktop_on:
                        self.desktop_once(table, (), commands)
        return False

    def desktop_once(self, table, targets, commands=(), orphans=()):
        if not table:
            return
        self.desktop_skip &= set(table)
        births = getattr(self, "_desktop_skip_birth", None)
        if births:
            for p in list(births):
                if p not in self.desktop_skip:
                    births.pop(p, None)
        for pid, provider in targets:
            if f"{provider}/desk-{pid}" not in self.sessions and not self._is_desktop_skipped(pid, table):
                self.place_desktop(pid, provider, table)
        clis = {p for p, _ in targets}
        for pid, provider, chat in sorted(commands, key=lambda c: len(wj.ancestors(c[0], table))):
            if clis & set(wj.ancestors(pid, table)) or \
                    any(wj.in_job(pid, s.job.h) for s in self.sessions.values() if s.desktop):
                continue
            if not self._is_desktop_skipped(pid, table) and pid not in self.adopted:
                self.place_command(pid, provider, chat, table)
        for pid, provider, chat in sorted(orphans, key=lambda c: c[0]):
            if pid not in table or wj.in_job(pid, self.root.h) or \
                    any(wj.in_job(pid, s.job.h) for s in self.sessions.values() if s.desktop):
                continue
            if not self._is_desktop_skipped(pid, table) and pid not in self.adopted:
                self.place_command(pid, provider, chat, table, orphaned=True)
        self.observe_desktop_git(table)
        self.observe_desktop_descendants(table)
        self.drop_ended()

    def place_command(self, pid, provider, chat, table, orphaned=False):
        var, value = PV.AGENT_ENV[provider][:2]
        if orphaned:
            still = lambda: (pid, provider, chat) in PV.orphaned_agent_commands(
                wj.process_table(), wj.image_path, wj.environment, candidates=(pid,))
            what = "orphaned agent command"
        elif provider == "codex":
            still = lambda: bool(chat) and PV.codex_agent_chat(pid, wj.process_table(), wj.image_path, wj.environment) == chat
            what = "agent command"
        elif provider == "antigravity":
            still = lambda: (pid, provider, chat) in PV.agent_commands(
                wj.process_table(), wj.image_path, wj.environment, candidates=(pid,))
            what = "agent command"
        else:
            still = lambda: (wj.environment(pid) or {}).get(var) == value
            what = "agent command"
        if not chat:
            return self.place_desktop(pid, provider, table, f"cmd-{pid}", still, what)
        name = PV.chat_session(chat)
        s = self.sessions.get(f"{provider}/{name}")
        if s is not None and s.desktop and not s.nested and self.join_desktop(s, pid, table, still, what=what):
            return s
        return self.place_desktop(pid, provider, table, name if s is None else f"{name}-{pid}", still, what)

    def _close_empty_session(self, s):
        self.hold_outside(s, False)
        self.sessions.pop(s.key, None)
        self.drop_lift(s.job, "its job holds no process any more")
        if hasattr(self, "_mr_io_capped"):
            self._mr_io_capped.discard(s.key)
        if hasattr(self, "_mr_abs_base_caps"):
            self._mr_abs_base_caps.pop(s.key, None)
        if hasattr(self, "_mr_session_caps"):
            self._mr_session_caps.pop(s.key, None)
        if hasattr(self, "_mr_io_totals"):
            self._mr_io_totals.pop(s.key, None)
        if self.disk_capped == s.key:
            self.disk_capped = None
        s.job.close()
        self.end_memory_pause(s.key, "the session ended")

    def drop_ended(self):
        now_wall = time.time()
        for s in [x for x in self.sessions.values() if x.desktop and not x.live_runs]:
            try:
                active = s.job.accounting()["active"]
            except OSError:
                continue
            if active == 0:
                self._close_empty_session(s)
                self.log(f"{'nested' if s.nested else 'desktop'} session {s.key} ended")
        # Reap idle empty non-desktop sessions so 24/7 daemons bound kernel job handles.
        non_desk = [
            x for x in self.sessions.values()
            if not x.desktop and not x.live_runs and not x.paused and x.cls != "exempt"
            and x.key not in self.mem_paused and x.key not in self.disk_paused
        ]
        over_cap = max(0, len(self.sessions) - MAX_SESSIONS)
        for s in sorted(non_desk, key=lambda x: x.t_last):
            idle_old = (now_wall - s.t_last) >= IDLE_SESSION_TTL_S
            if not idle_old and over_cap <= 0:
                continue
            try:
                active = s.job.accounting()["active"]
            except OSError:
                continue
            if active == 0:
                self._close_empty_session(s)
                over_cap = max(0, over_cap - 1)
                self.log(f"idle session {s.key} reaped")

    def place_desktop(self, pid, provider, table, name=None, still=None, what="desktop CLI"):
        name, image = name or f"desk-{pid}", table[pid][1]
        key = f"{provider}/{name}"
        if any(e[0] == key for e in self.pending_lifts):
            return None
        still = still or (lambda: PV.DESKTOP_CLIS[provider][1] in (wj.image_path(pid) or "").lower())

        def refuse(why, err=None, birth=_UNSET):
            self._mark_desktop_skip(pid, birth=birth)
            self.decide("desktop_refused", key, requested={"pid": pid, "image": image}, error=err, reason=why)

        if self.own_or_parent(pid, table):
            return refuse("that process is the Guardian daemon or one of its parents")
        if wj.in_job(pid, self.root.h):
            return refuse("the process is already in Guardian's tree")
        if is_protected_utility(pid, table):
            return refuse(f"{image} is a protected desktop/system utility and stays outside Guardian's jobs")
        why_ex = _interactive_exempt_reason(pid, table, wj.image_path)
        if why_ex:
            return refuse(why_ex)
        handle = wj.open_waitable(pid)
        if not handle:
            return None
        if not still():
            b = _birth_of_handle(handle)
            wj.CloseHandle(handle)
            return refuse(f"the process is no longer the {what} the scan found", birth=b)
        try:
            self.provider(provider)
            job = wj.Job.create(self.jobname("d", provider, name))
        except (wj.JobTaken, OSError) as e:
            b = _birth_of_handle(handle)
            wj.CloseHandle(handle)
            return refuse(taken_reason(e) if isinstance(e, wj.JobTaken) else "Guardian could not create or open the "
                          "desktop job", str(e), birth=b)
        err = self.assign_chain(pid, [job])
        if err:
            job.close()
            if (self.control and what in ("agent command", "orphaned agent command") and not wj.has_exited(handle)
                    and _interactive_exempt_reason(pid, table, wj.image_path) is None):
                self._apply_desktop_h1_fallback(key, pid, image, table, err)
            b = _birth_of_handle(handle)
            wj.CloseHandle(handle)
            return refuse("the process cannot join a fresh job (protected, or in a job that allows no nesting)",
                          err, birth=b)
        return self.start_desktop_session(job, provider, name, pid, table, handle, image, what)

    def start_desktop_session(self, job, provider, name, pid, table, handle, image, what):
        key = f"{provider}/{name}"
        s = self.sessions[key] = Session(provider, name, "normal", job)
        s.desktop, s.app_pids = True, set(wj.ancestors(pid, table))
        budget = self._current_desktop_budget()
        if s.cls != "exempt" and self._is_active_mr() and getattr(self, "_mr_pool_cap_cores", None) is not None:
            self._mr_session_caps[key] = budget
            self._mr_abs_base_caps[key] = budget
        try:
            if self.control:
                job.set_limits(priority=self.pool_priority)
            if self.mask:
                wj.set_job_affinity(job, self.mask)
        except OSError as e:
            self.log(f"desktop limits for {key} failed: {e}")
        self.apply_session(s, self.desktop_want(s, None, budget), budget)
        try:
            self.track_desktop(s, pid, handle, image, what, limits=self.control)
        except Exception:
            if handle:
                wj.CloseHandle(handle)
            self.sessions.pop(key, None)
            raise
        return s

    def check_desktop_git(self, s, root_pid, pid, table, root_handle, fresh_job=False):
        def eligible():
            latest = wj.process_table()
            chain = wj.ancestors(pid, latest) if pid in latest else []
            return (not wj.has_exited(root_handle) and latest.get(pid) == table.get(pid)
                    and latest.get(pid, (0, ""))[1].lower() == "git.exe" and root_pid in chain
                    and all(latest[p][1].lower() != "language_server.exe"
                            and not PV.app_of(p, latest[p][1], wj.image_path) for p in chain[:chain.index(root_pid)])
                    and wj.verified_desktop_lineage(root_pid, pid, latest)
                    and not self.own_or_parent(pid, latest)
                    and wj.in_job(pid, self.root.h) is False
                    and all(wj.in_job(pid, other.job.h) is False for other in self.sessions.values()
                            if other is not s and other.desktop))

        allow = fresh_job or (s.limits is not None and s.limits.get("processes") is None)
        result = wj.checked_desktop_assign(pid, s.job, eligible=eligible, allow_assign=allow)
        if result.get("member"):
            return dict(result, holder=s.key)
        if result["state"] not in ("refused", "outside") or "birth" not in result:
            return result
        if s.cls != "normal" or s.paused or self.ladder_paused(s.key) or self.disk_capped == s.key:
            return dict(result, retry="a separate job would change the parent session policy")
        name = f"{s.name}-git-{pid}"
        key = f"{s.provider}/{name}"
        wait = wj.open_waitable(pid)
        if not wait:
            return dict(result, retry="could not reopen for placement")
        job = None
        try:
            if key in self.sessions or any(e[0] == key for e in self.pending_lifts):
                return dict(result, retry="job name in use")
            job = wj.Job.create(self.jobname("d", s.provider, name))
            retry = wj.checked_desktop_assign(pid, job, expected_birth=result["birth"],
                                              eligible=lambda: eligible() and wj.in_job(pid, s.job.h) is False)
            retry["first"] = result
            if retry.get("member"):
                placed, handle = job, wait
                job, wait = None, None
                self.start_desktop_session(placed, s.provider, name, pid, table, handle, table[pid][1], "agent Git")
                retry["holder"] = key
            return retry
        except (OSError, wj.JobTaken) as exc:
            return dict(result, retry_error=str(exc))
        finally:
            if job is not None:
                job.close()
            if wait:
                wj.CloseHandle(wait)

    def observe_desktop_git(self, table):
        roots = {r.pid: r for r in self.live.values() if isinstance(r, Adopted)
                 and r.est_source == "desktop" and r.session.provider == "antigravity"}
        if not roots:
            return
        candidates = {p for p, (_, image) in table.items() if image.lower() == "git.exe"}
        for s in {r.session for r in roots.values()}:
            for p in s.git_seen.keys() - candidates:
                del s.git_seen[p]
        for pid in candidates:
            root = next((roots[p] for p in wj.ancestors(pid, table) if p in roots), None)
            if not root or pid in roots:
                continue
            s = root.session
            seen = s.git_seen.get(pid)
            if seen:
                birth, retry_after = seen
                if time.monotonic() < retry_after:
                    probe = wj.checked_desktop_assign(pid, s.job, eligible=lambda: True,
                                                      expected_birth=birth, allow_assign=False)
                    if probe.get("birth") == birth:
                        continue
            result = self.check_desktop_git(s, root.pid, pid, table, root.handle)
            self.record_desktop_git(s, root.pid, pid, result)

    def record_desktop_git(self, s, root, pid, result):
        if result.get("birth") is not None:
            delay = math.inf if result.get("member") else 30
            s.git_seen[pid] = (result["birth"], time.monotonic() + delay)
        self.decide("desktop_git", s.key, requested={"pid": pid, "root": root, "image": "git.exe"},
                    readback=result, reason=f"Windows Git job check: {result['state']}")

    def _recover_escaped_descendant(self, s, root_pid, pid, table, root_handle, assign_err, allow_sub=True):
        """Recover a WinError-5 non-Git descendant into a fresh nested desktop job, else apply H1 fallback."""
        if pid not in table or self.own_or_parent(pid, table):
            return {"state": "skipped"}
        if wj.in_job(pid, self.root.h) or any(
                wj.in_job(pid, other.job.h) for other in self.sessions.values() if other.desktop):
            return {"state": "already_governed"}
        if _interactive_exempt_reason(pid, table, wj.image_path) is not None:
            return {"state": "exempt"}
        wait = wj.open_waitable(pid)
        if not wait:
            return {"state": "exited"}
        job = None
        try:
            if wj.has_exited(wait):
                return {"state": "exited"}
            latest = wj.process_table()
            if (latest.get(pid) != table.get(pid)
                    or root_pid not in wj.ancestors(pid, latest)
                    or (root_handle and wj.has_exited(root_handle))
                    or self.own_or_parent(pid, latest)):
                return {"state": "changed"}
            if is_protected_utility(pid, latest) or _interactive_exempt_reason(pid, latest, wj.image_path) is not None:
                return {"state": "exempt"}
            birth_cache = {root_pid: _birth_of_handle(root_handle), pid: _birth_of_handle(wait)}
            if not _birth_lineage_ok(root_pid, pid, latest, birth_cache):
                return {"state": "reused_pid"}
            image = latest[pid][1]
            if (allow_sub and s.cls == "normal" and not s.paused
                    and not self.ladder_paused(s.key) and self.disk_capped != s.key
                    and "-sub-" not in s.name):
                sub_name = f"{s.name}-sub-{pid}"
                sub_key = f"{s.provider}/{sub_name}"
                if sub_key not in self.sessions and not any(e[0] == sub_key for e in self.pending_lifts):
                    try:
                        job = wj.Job.create(self.jobname("d", s.provider, sub_name))
                        sub_err = self.assign_chain(pid, [job])
                        if not sub_err:
                            placed, handle = job, wait
                            job, wait = None, None
                            self.start_desktop_session(
                                placed, s.provider, sub_name, pid, latest, handle, image, "agent descendant"
                            )
                            self.decide(
                                "desktop_descendant", s.key,
                                requested={"pid": pid, "root": root_pid, "image": image},
                                readback={"state": "separate_job", "holder": sub_key, "first_error": assign_err},
                                reason=f"recovered WinError-5 descendant {image} into nested desktop job {sub_key}",
                            )
                            return {"state": "separate_job", "holder": sub_key}
                    except (OSError, wj.JobTaken):
                        pass
                    finally:
                        if job is not None:
                            job.close()
                            job = None
            if self.control and not wj.has_exited(wait):
                rb = self._apply_desktop_h1_fallback(s.key, pid, image, latest, assign_err)
                return {"state": "h1_fallback", "readback": rb}
            return {"state": "failed"}
        finally:
            if job is not None:
                job.close()
            if wait:
                wj.CloseHandle(wait)

    def observe_desktop_descendants(self, table):
        """Periodically sweep live desktop roots to catch late-escaped or WinError-5 non-Git descendants."""
        retry = getattr(self, "_desc_retry", None)
        if retry is None:
            retry = self._desc_retry = {}
        for p in list(retry):
            if p not in table:
                retry.pop(p, None)
        roots = [
            r for r in self.live.values()
            if isinstance(r, Adopted) and r.est_source == "desktop" and r.pid in table
            and r.session.cls == "normal" and not r.session.paused
            and not self.ladder_paused(r.session.key) and self.disk_capped != r.session.key
        ]
        if not roots:
            return
        governed = set()
        try:
            governed.update(self.root.pids())
        except OSError:
            pass
        for s in [x for x in self.sessions.values() if x.desktop]:
            try:
                governed.update(s.job.pids())
            except OSError:
                pass
        own = self.own_pids() | set(wj.ancestors(os.getpid(), table))
        active_subs = sum(1 for x in self.sessions.values() if x.desktop and "-sub-" in x.name)
        recovered_this_pass = 0
        separate_roots = set()
        birth_cache = {}
        demoted = getattr(self, "_mr_h1_demoted", None) or {}
        now = time.monotonic()
        for r in roots:
            if recovered_this_pass >= 6:
                break
            if r.handle and wj.has_exited(r.handle):
                continue
            if r.pid not in birth_cache:
                birth_cache[r.pid] = _birth_of_handle(r.handle)
            for p in desktop_sweep(r.pid, table, wj.image_path, own):
                if p in governed or p == r.pid:
                    continue
                if separate_roots and separate_roots.intersection(wj.ancestors(p, table)):
                    continue
                if not _birth_lineage_ok(r.pid, p, table, birth_cache):
                    continue
                if r.session.provider == "antigravity" and table[p][1].lower() == "git.exe":
                    continue
                cur_birth = birth_cache.get(p)
                if cur_birth is None:
                    cur_birth = process_birth(p)
                    birth_cache[p] = cur_birth
                info = demoted.get(p)
                if info is not None and info.get("birth") == cur_birth:
                    cur_prio = wj.priority_class(p)
                    cur_io = wj.io_priority(p)
                    prio_ok = (not info.get("prio_applied")) or (cur_prio == self.pool_priority) or bool(info.get("clamped"))
                    io_ok = (not info.get("io_applied")) or (cur_io == self.agent_io)
                    if prio_ok and io_ok:
                        continue
                seen = retry.get(p)
                if seen is not None:
                    birth, retry_after = seen
                    if cur_birth == birth and now < retry_after:
                        continue
                if recovered_this_pass >= 6:
                    break
                e = self.assign_chain(p, [r.session.job])
                if not e:
                    governed.add(p)
                    recovered_this_pass += 1
                    self.decide(
                        "desktop_descendant", r.session.key,
                        requested={"pid": p, "root": r.pid, "image": table[p][1]},
                        readback={"state": "joined_parent"},
                        reason=f"late descendant {table[p][1]} joined {r.session.key}",
                    )
                else:
                    allow_sub = ("-sub-" not in r.session.name and active_subs < 24)
                    rec = self._recover_escaped_descendant(r.session, r.pid, p, table, r.handle, e, allow_sub=allow_sub)
                    recovered_this_pass += 1
                    if rec["state"] == "separate_job":
                        active_subs += 1
                        separate_roots.add(p)
                        governed.add(p)
                    elif rec["state"] not in ("exited", "already_governed"):
                        retry[p] = (cur_birth, now + 300.0)

    def join_desktop(self, s, pid, table, still, what="agent command"):
        if self.own_or_parent(pid, table) or wj.in_job(pid, self.root.h):
            return False
        if s.provider == "antigravity" and table[pid][1].lower() == "git.exe" and (
                s.limits is None or s.limits.get("processes")) and wj.in_job(pid, s.job.h) is not True:
            return False
        handle = wj.open_waitable(pid)
        if not handle:
            return True
        if not still() or self.assign_chain(pid, [s.job]):
            wj.CloseHandle(handle)
            return False
        try:
            self.track_desktop(s, pid, handle, table[pid][1], what)
        except Exception:
            wj.CloseHandle(handle)
            raise
        return True

    def track_desktop(self, s, pid, handle, image, what, limits=False):
        fresh = wj.process_table()
        own = self.own_pids() | set(wj.ancestors(os.getpid(), fresh))
        failed, moved, exited, separate, separate_desc = [], 1, 0, 0, 0
        separate_roots = set()
        if s.provider == "antigravity" and image.lower() == "git.exe" and what != "agent Git":
            result = wj.checked_desktop_assign(pid, s.job, eligible=lambda: True, allow_assign=False)
            if result.get("member"):
                result["holder"] = s.key
            self.record_desktop_git(s, pid, pid, result)
        birth_cache = {pid: _birth_of_handle(handle)}
        for p in desktop_sweep(pid, fresh, wj.image_path, own):
            if separate_roots and separate_roots.intersection(wj.ancestors(p, fresh)):
                continue
            if not _birth_lineage_ok(pid, p, fresh, birth_cache):
                continue
            if s.provider == "antigravity" and fresh[p][1].lower() == "git.exe":
                result = self.check_desktop_git(s, pid, p, fresh, handle, fresh_job=limits)
                self.record_desktop_git(s, pid, p, result)
                if result.get("member"):
                    if result.get("holder") == s.key:
                        moved += 1
                    else:
                        separate += 1
                        separate_roots.add(p)
                elif result["state"] == "exited":
                    exited += 1
                else:
                    failed.append({"pid": p, "image": fresh[p][1], **result})
                continue
            e = self.assign_chain(p, [s.job])
            if e:
                active_subs = sum(1 for x in self.sessions.values() if x.desktop and "-sub-" in x.name)
                allow_sub = (what != "agent descendant" and "-sub-" not in s.name
                             and separate_desc < 6 and active_subs < 24)
                rec = self._recover_escaped_descendant(s, pid, p, fresh, handle, e, allow_sub=allow_sub)
                if rec["state"] == "separate_job":
                    separate_desc += 1
                    separate_roots.add(p)
                elif rec["state"] not in ("already_governed", "exited"):
                    failed.append({"pid": p, "image": fresh[p][1], "error": e, "recovery": rec["state"]})
            else:
                moved += 1
        readback = {"processes": moved, "failed": failed[:5]}
        if separate_desc > 0:
            readback["separately_governed_descendants"] = separate_desc
        if s.provider == "antigravity":
            readback.update(exited_git=exited, separately_governed_git=separate)
        if limits:
            readback["limits"] = self.desktop_limits(s, True)
            if self.reserve_engaged and "error" not in readback["limits"]:
                self.apply_reserve(getattr(self.sample, "commit_headroom_gib", None))
                readback["limits"] = s.limits
        coverage = self.coverage_of(pid, s)
        if failed and s.provider == "antigravity":
            coverage = f"partial ({len(failed)} unverified descendants); root: {coverage}"
        readback["coverage"] = coverage
        app = (PV.DESKTOP_CLIS.get(s.provider) or PV.AGENT_ENV.get(s.provider) or ("app",))[-1]
        run = Adopted(uuid.uuid4().hex[:12], s, pid, handle,
                      f"{image} ({'desktop' if what == 'desktop CLI' else what})", coverage)
        run.est_source = "desktop"
        self.live[run.run_id] = run
        s.live_runs += 1
        self.ledger.run_requested({"run_id": run.run_id, "provider": s.provider, "session": s.name, "cls": s.cls,
                                   "fingerprint": hashlib.sha1(f"{s.provider}|desktop".encode()).hexdigest()[:16],
                                   "label": run.label, "est_gib": 0.0, "est_source": "desktop",
                                   "unprofiled": False, "t_request": time.time(), "coverage": coverage})
        self.ledger.run_update(run.run_id, state="running", t_start=time.time(), pid=pid)
        self.decide("desktop", s.key, requested={"pid": pid, "image": image}, readback=readback,
                    reason=f"{what} {image} and {moved - 1} child processes joined a desktop job under the {app}'s "
                           f"job")

    def desktop_limits(self, s, on):
        n = self.cfg["safety"]["desktop_process_limit"] if on else None
        gib = self.cfg["memory"]["desktop_commit_limit_gib"] if on else None
        try:
            got = s.job.limits()
            if n or gib or got["pids_max"] or got["mem_max_bytes"]:
                s.job.set_limits(pids=n and int(n), clear_pids=not n, mem_max_bytes=gib and gib * 2**30,
                                 clear_mem=not gib)
                got = s.job.limits()
        except OSError as e:
            self.log(f"{'setting' if on else 'lifting'} the process and memory limits of {s.key} failed: {e}")
            return {"error": str(e)}
        s.limits = {"processes": got["pids_max"],
                    "commit_gib": round(got["mem_max_bytes"] / 2**30, 2) if got["mem_max_bytes"] else None}
        return s.limits

    def set_desktop(self, on, reason):
        self.desktop_on = on
        released = [s for s in self.sessions.values() if s.desktop and not s.nested] if not on else []
        failed_keys = []
        for s in released:
            lifted = "error" not in self.desktop_limits(s, False)
            try:
                s.job.set_cpu()
            except OSError as e:
                lifted = False
                self.log(f"releasing CPU cap of {s.key} failed: {e}")
            try:
                if s.job.limits()["priority"]:
                    s.job.set_limits(priority="normal")
            except OSError as e:
                lifted = False
                self.log(f"releasing priority of {s.key} failed: {e}")
            try:
                if s.job.limits()["flags"] & wj.LIMIT_AFFINITY:
                    wj.set_job_affinity(s.job, (1 << wj.NCPU) - 1)
            except OSError as e:
                lifted = False
                self.log(f"releasing affinity of {s.key} failed: {e}")
            try:
                pids = s.job.pids()
                self.restore_priority(pids)
            except OSError as e:
                self.log(f"restoring member priority of {s.key} failed: {e}")
            if self.disk_capped == s.key:
                self.disk_lift("rate_cap")
                if self.disk_capped == s.key:
                    lifted = False
            mr_io = getattr(self, "_mr_io_capped", None)
            if mr_io and s.key in mr_io:
                try:
                    s.job.set_io_rate(None)
                    mr_io.discard(s.key)
                except OSError as e:
                    lifted = False
                    self.log(f"releasing MR I/O rate cap of {s.key} failed: {e}")
            err = self.hold_outside(s, False)
            if err:
                self.log(f"releasing the runs of {s.key} outside the pool failed: {err}")
            for r in [r for r in self.live.values() if r.session is s and isinstance(r, Adopted)]:
                self.end_adopted(r, "desktop jobs switched off; the CLI keeps running outside Guardian")
            self.sessions.pop(s.key, None)
            if hasattr(self, "_mr_abs_base_caps"):
                self._mr_abs_base_caps.pop(s.key, None)
            if hasattr(self, "_mr_session_caps"):
                self._mr_session_caps.pop(s.key, None)
            if lifted:
                self.drop_lift(s.job)
                s.job.close()
            else:
                failed_keys.append(s.key)
                self.lift_later(s.key, s.job, s, own=True)
            self.end_memory_pause(s.key, "desktop jobs switched off, so the session left Guardian")
        if not on:
            self._restore_h1_demoted()
            bg_dem = getattr(self, "_bg_demoter", None)
            if bg_dem is not None:
                bg_dem.restore_all("desktop jobs switched off")
        self.desktop_skip.clear()
        births = getattr(self, "_desktop_skip_birth", None)
        if births is not None:
            births.clear()
        rb = {
            "released": len(released),
            "nested_kept": sum(1 for s in self.sessions.values() if s.nested),
        }
        if failed_keys:
            rb["lift_failed"] = failed_keys
        self.decide("desktop", "desktop jobs", requested=on,
                    readback=rb,
                    error=(f"deferred release for {', '.join(failed_keys)}" if failed_keys else None),
                    reason=f"{reason}: " + ("the desktop apps' agent CLIs and agent commands go into desktop jobs" if on
                                            else "desktop jobs released, none placed"))

    def desktop_priority(self, s, name):
        try:
            s.job.set_limits(priority=name)
        except OSError as e:
            self.log(f"priority {name} for {s.key} failed: {e}")

    # ---- I/O and memory priority -------------------------------------------------------------------------------
    def members(self):
        pids = set()
        for job in [self.root] + [s.job for s in self.sessions.values() if s.desktop]:
            try:
                pids.update(job.pids())
            except OSError:
                pass
        return pids

    def nice_sweep(self, members=None):
        members = self.members() if members is None else members
        for pid in members - self.niced.keys():
            io = self.io_override.get(pid, self.agent_io)
            self.niced[pid] = wj.set_io_priority(pid, io) & wj.set_memory_priority(pid, self.agent_memory)
        for pid in self.niced.keys() - members:
            del self.niced[pid]
        if self.io_override.keys() - members:
            self.io_override = {p: v for p, v in self.io_override.items() if p in members}
        mr_prio = getattr(self, "_mr_io_prio_pids", None)
        if mr_prio:
            for pid in list(mr_prio):
                if pid not in members:
                    mr_prio.pop(pid, None)
        reg = getattr(self, "_pid_registry", None)
        if reg is not None:
            reg.prune(members)

    def restore_priority(self, pids):
        pid_set = set(pids)
        reg = getattr(self, "_pid_registry", None)
        for pid in pids:
            wj.set_io_priority(pid, "normal")
            wj.set_memory_priority(pid, "normal")
            self.niced.pop(pid, None)
            if reg is not None:
                reg.pop(pid, None)
        mr_prio = getattr(self, "_mr_io_prio_pids", None)
        if mr_prio:
            for pid in pid_set:
                mr_prio.pop(pid, None)
        self.io_override = {p: v for p, v in self.io_override.items() if p not in pid_set}

    def set_agent_priority(self, io=None, memory=None, reason="set by Stan"):
        if io is not None and io not in wj.IO_PRIORITY:
            raise ValueError(f"io must be one of {', '.join(wj.IO_PRIORITY)}")
        if memory is not None and memory not in wj.MEMORY_PRIORITY:
            raise ValueError(f"memory must be one of {', '.join(wj.MEMORY_PRIORITY)}")
        before = {"io": self.agent_io, "memory": self.agent_memory}
        self.agent_io, self.agent_memory = io or self.agent_io, memory or self.agent_memory
        self.niced.clear()
        self.decide("agent_priority", "agent processes", before, {"io": self.agent_io, "memory": self.agent_memory},
                    reason=reason)
