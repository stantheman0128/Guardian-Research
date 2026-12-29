"""1 Hz control loop, Policy 7 / MR-Headway / ABS actuation, async disk loop, rollback, and shutdown mixin."""
import collections
import ctypes
import ctypes.wintypes as _wt
import math
import os
import re
import shutil
import time
import traceback
from dataclasses import replace

from . import backpressure_protocol as BP
from . import exempt_protection as EP
from . import policy as P
from . import providers as PV
from . import sensors
from . import storage_attribution
from . import winjob as wj
from .multires_scheduler import VERSION as MR_VERSION
from .daemon_state import (
    DISK_FREE_EVERY,
    DISK_FREE_KEEP,
    DISK_RECORD_BUSY,
    DISK_RECORD_MS,
    FALL_RECORD_GIB_PER_MIN,
    IO_NOW_SECONDS,
    GiB,
    MiB,
    Session,
    _safe_cmdline,
    physical_peak,
    taken_reason,
)

# Canonical interactive foreground images derived from exempt_protection (single source of truth).
_FG_EXEMPT_IMAGES = frozenset(
    img.lower() for img in (
        *EP.VOICE_DICTATION_IMAGES,
        *EP.IME_IMAGES,
        *EP.SCREENSHOT_IMAGES,
        "chrome.exe",
        "chrome_proxy.exe",
    )
)


MR_FALLBACK_AFTER_FAILS = 3
MR_RECOVER_AFTER_OKS = 3


_SELF_K32 = ctypes.WinDLL("kernel32", use_last_error=True) if hasattr(ctypes, "WinDLL") else None
if _SELF_K32 is not None:
    _SELF_K32.GetCurrentProcess.restype = ctypes.c_void_p
    _SELF_K32.GetProcessTimes.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_wt.FILETIME), ctypes.POINTER(_wt.FILETIME),
        ctypes.POINTER(_wt.FILETIME), ctypes.POINTER(_wt.FILETIME),
    ]
    _SELF_K32.GetProcessTimes.restype = _wt.BOOL


def _self_cpu_s():
    """Return this daemon process's cumulative CPU time in seconds (Windows GetProcessTimes)."""
    if _SELF_K32 is None:
        return None
    try:
        created, exited, kernel, user = (_wt.FILETIME() for _ in range(4))
        if not _SELF_K32.GetProcessTimes(_SELF_K32.GetCurrentProcess(), ctypes.byref(created),
                                         ctypes.byref(exited), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        k = (kernel.dwHighDateTime << 32) | kernel.dwLowDateTime
        u = (user.dwHighDateTime << 32) | user.dwLowDateTime
        return (k + u) * 1e-7
    except Exception:
        return None


class ControlMixin:
    """Mixin owning pool/session caps, Policy 7, MR-Headway, ABS PWM, disk rule, rollback, and shutdown."""

    # ---- single-source-of-truth engine & budget helpers ------------------------------------------------------
    def _is_active_mr(self):
        return (getattr(self, "policy_engine", "policy7") == "mr_headway"
                and not getattr(self, "shadow_mode", False)
                and not getattr(self, "_mr_fallback_p7", False))

    def _active_policy_version(self):
        return MR_VERSION if self._is_active_mr() else P.POLICY_VERSION

    def _quiet_ceiling_percent(self):
        q = getattr(self, "quiet", None)
        if not q or not self.control:
            return None
        if hasattr(q, "ceiling_percent"):
            return q.ceiling_percent()
        if q.active and q.limit is not None:
            return q.limit
        return None

    def active_pool_cap_cores(self):
        """Effective pool CPU ceiling in cores (None means uncapped in active MR-Headway)."""
        if self._is_active_mr():
            mr_cap = getattr(self, "_mr_pool_cap_cores", None)
            q_pct = self._quiet_ceiling_percent()
            q_cores = max(0.05, q_pct / 100.0 * self.world) if q_pct is not None else None
            if mr_cap is not None and q_cores is not None:
                return round(min(float(self.world), float(mr_cap), q_cores), 2)
            if mr_cap is not None:
                return round(min(float(self.world), float(mr_cap)), 2)
            if q_cores is not None:
                return round(min(float(self.world), q_cores), 2)
            return None
        return round(self.effective_cap() / 100.0 * self.world, 2)

    def active_pool_cap_percent(self):
        if self._is_active_mr():
            cores = self.active_pool_cap_cores()
            if cores is None:
                return 100.0
            return round(min(100.0, max(1.0, cores / max(1, self.world) * 100.0)), 2)
        return self.effective_cap()

    def active_session_caps(self):
        if self._is_active_mr():
            return dict(getattr(self, "_mr_session_caps", {}))
        return dict(self.alloc.caps)

    def _current_desktop_budget(self):
        """Effective CPU core budget for newly placed or provider-updated desktop/nested jobs."""
        if self._is_active_mr():
            cores = self.active_pool_cap_cores()
            if cores is None:
                return round(max(0.05, float(self.world)), 2)
            if cores <= 4.0:
                active_n = sum(1 for x in self.sessions.values() if x.cls != "exempt" and x.usage > 0.05)
                if active_n >= 1:
                    return round(max(0.25, float(cores) / (active_n + 1)), 2)
            return round(max(0.05, float(cores)), 2)
        return self.effective_cap() / 100.0 * self.world

    def backpressure(self, *, rclass=None, max_workers=6, session=None, daemon_state=None):
        """Unified BackpressureSignal translation; never leaks shadow MR decisions or stale ABS state."""
        active_mr = self._is_active_mr() and self.control
        if active_mr:
            dec = getattr(self, "_mr_last_dec", None)
            plan = getattr(self, "_mr_last_plan", None)
            act = getattr(self, "_abs_act", None)
        else:
            dec = plan = act = None
        if daemon_state is None:
            smp = getattr(self, "sample", None)
            cap_cores = self.active_pool_cap_cores() if self.control else None
            sessions = getattr(self, "sessions", {})
            providers = getattr(self, "providers", {})
            hold = bool(getattr(self, "hold", False))
            mem = getattr(self, "mem", P.MemState())
            mem_paused = getattr(self, "mem_paused", set())
            disk_paused = getattr(self, "disk_paused", frozenset())
            probe_last = getattr(self, "probe_last", None)
            sessions_list = []
            for k, s in sessions.items():
                if session is not None and s is not session:
                    continue
                sessions_list.append({
                    "key": k,
                    "paused": bool(s.paused or self.ladder_paused(k)),
                    "provider_paused": bool(providers.get(s.provider, {}).get("paused", False)),
                    "runs": s.live_runs,
                    "usage": s.usage,
                })
            prov_list = [{"name": n, "paused": p["paused"]} for n, p in providers.items()
                         if session is None or n == session.provider]
            adm_open = bool(self.cap.admission_open) and not hold
            daemon_state = {
                "control": self.control,
                "policy_engine": getattr(self, "policy_engine", "policy7"),
                "shadow_mode": bool(getattr(self, "shadow_mode", False)),
                "cap": self.active_pool_cap_percent() if self.control else None,
                "cap_cores": cap_cores,
                "available_gib": getattr(smp, "available_gib", None) if smp else None,
                "commit_headroom_gib": getattr(smp, "commit_headroom_gib", None) if smp else None,
                "cpu_busy": getattr(smp, "cpu_busy", None) if smp else None,
                "admission": {"open": adm_open, "hold": hold,
                              "reason": "HELD_BY_USER" if hold else self.cap.admission_reason},
                "memory": {"rung": mem.rung, "reserve_engaged": self.reserve_engaged,
                           "paused": sorted(mem_paused)},
                "disk": {"experience": self.disk_level,
                         "level": (self.disk_worst or (None, None, None))[2],
                         "rung": self.disk.rung,
                         "modified_gib": (self.disk_reading or {}).get("modified_gib"),
                         "paused": sorted(disk_paused)},
                "providers": prov_list,
                "sessions": sessions_list,
                "experience": {"level": self.experience(time.monotonic())[0] if hasattr(self, "cfg") else None,
                               "probe": probe_last},
            }
        return BP.translate_backpressure(
            dec, plan=plan, abs_actuator=act, daemon_state=daemon_state,
            rclass=rclass, max_workers=max_workers,
        )

    def _set_session_cpu_cores(self, s, cores, pool_budget=None):
        """Set job CPU cap in the job's real kernel coordinate frame (nested tree jobs scale by parent cap, E8b)."""
        if not s.desktop and pool_budget is not None and pool_budget > 0:
            if cores >= 0.98 * pool_budget:
                s.job.set_cpu()
            else:
                s.job.set_cpu(max_cores=(cores / pool_budget) * wj.NCPU)
        else:
            s.job.set_cpu(max_cores=cores)

    # ---- core caps, commit reserve & pending lifts -----------------------------------------------------------
    def set_pool_priority(self, name, reason):
        before = self.root.limits()["priority"]
        err = None
        try:
            self.root.set_limits(priority=name)
        except OSError as e:
            err = str(e)
        self.pool_priority_readback = self.root.limits()["priority"]
        if err is None:
            self.pool_priority = name
        self.decide("pool_priority", "AllAgents", before, name, self.pool_priority_readback, err, reason)
        if err is None:
            for s in self.sessions.values():
                if s.desktop:
                    self.desktop_priority(s, name)
        return err

    def effective_cap(self):
        q = getattr(self, "quiet", None)
        return q.effective(self.cap.cap) if q and self.control else self.cap.cap

    def apply_cap(self, kind, reason):
        cores = self.effective_cap() / 100 * self.world
        before = self.root.cpu()
        err = None
        try:
            self.root.set_cpu(max_cores=cores)
        except OSError as e:
            err = str(e)
        rb = self.root.cpu()
        self.retry_cpu = bool(err or abs((rb.get("cores") or 0) - cores) > .02)
        self.decide(kind, "AllAgents", before.get("cores"), {"cap_percent": self.effective_cap(), "cores": round(cores, 2)},
                    round(rb.get("cores", 0), 2) if rb.get("cores") is not None else None, err, reason,
                    policy_version=self._active_policy_version())
        return err

    def set_hard_limit(self, gib, reason):
        before = self.root.limits()["mem_max_bytes"]
        err = None
        try:
            if gib:
                self.root.set_limits(mem_max_bytes=gib * GiB)
            else:
                self.root.set_limits(clear_mem=True)
        except OSError as e:
            err = str(e)
        rb = self.root.limits()["mem_max_bytes"]
        self.root_mem_gib = rb / GiB if rb else None
        self.decide("memory_limit", "AllAgents", round(before / GiB, 2) if before else None, gib,
                    round(rb / GiB, 2) if rb else None, err, reason)
        return err

    def reserve_jobs(self):
        m = self.cfg["memory"]
        jobs = [("AllAgents", self.root, m["job_commit_hard_limit_gib"], self.root_mem_gib, None)]
        for s in self.sessions.values():
            if s.desktop:
                jobs.append((s.key, s.job, None if s.nested else m["desktop_commit_limit_gib"],
                             (s.limits or {}).get("commit_gib"), s))
        return jobs

    def apply_reserve(self, head):
        m = self.cfg["memory"]
        reserve, was = m["commit_reserve_gib"], self.reserve_engaged
        jobs, commits = self.reserve_jobs(), {}
        for key, job, _, _, _ in jobs:
            try:
                commits[key] = None if reserve is None else job.commit() / GiB
            except OSError:
                commits[key] = None
        engaged = P.reserve_engaged(was, head, self.cfg)
        spare, held, writes, changes = P.reserve_step(
            self.reserve_clamped, head, {k: (commits[k], static, written) for k, _, static, written, _ in jobs},
            self.cfg, engaged, frozenset(k for k, _, _, _, s in jobs if s is not None))
        errors = {}
        for key, job, _, _, s in jobs:
            if key not in writes:
                continue
            try:
                if writes[key] is None:
                    job.set_limits(clear_mem=True)
                else:
                    job.set_limits(mem_max_bytes=max(MiB, math.ceil(writes[key] * GiB / MiB) * MiB))
                rb = job.limits()["mem_max_bytes"]
            except OSError as e:
                errors[key] = str(e)
                if key not in self.reserve_failed:
                    self.log(f"commit reserve: {'lifting' if writes[key] is None else 'setting'} the memory limit of "
                             f"{key} failed: {e}")
                continue
            if s is None:
                self.root_mem_gib = rb / GiB if rb else None
            else:
                s.limits = {"processes": (s.limits or {}).get("processes"),
                            "commit_gib": round(rb / GiB, 2) if rb else None}
        self.reserve_spare, self.reserve_clamped, self.reserve_commits = spare, held, commits
        self.reserve_engaged = engaged
        self.reserve_failed = frozenset(k for k in commits
                                        if k in errors or (k in self.reserve_failed and k not in writes))
        r2 = lambda v: None if v is None else round(v, 2)
        line = m["commit_reserve_engage_gib"]
        where = ("commit headroom unknown" if head is None else f"commit headroom {head:.1f} GiB" + (
            "" if spare is None else f", {spare:.1f} GiB above the {reserve:g} GiB reserve"))
        if engaged != was:
            self.decide("commit_reserve_engage", "agent jobs", requested=engaged,
                        readback={"headroom_gib": r2(head), "reserve_gib": reserve, "spare_gib": r2(spare),
                                  "engage_gib": line, "lift_gib": None if line is None else line + P.RESERVE_LIFT_GIB,
                                  "jobs": len(jobs), "failed": sorted(errors) or None},
                        reason=(f"{where}, under the {line:g} GiB line: each agent job may now grow only by the spare"
                                if engaged and line is not None else
                                "commit_reserve_engage_gib is null, so the limits are held all the time" if engaged else
                                "the commit reserve is off: its limits are lifted to the static limits or none"
                                if reserve is None else
                                f"{where}, back at {line + P.RESERVE_LIFT_GIB:g} GiB: the limits are lifted to the "
                                f"static limits or none"))
        limit = {k: self.root_mem_gib if s is None else (s.limits or {}).get("commit_gib") for k, _, _, _, s in jobs}
        for key, now in changes:
            by_floor = not now and engaged and spare < P.RESERVE_UNCLAMP_GIB
            self.decide("commit_reserve", key, requested=now, error=errors.get(key),
                        readback={"headroom_gib": r2(head), "reserve_gib": reserve, "spare_gib": r2(spare),
                                  "commit_gib": r2(commits[key]), "limit_gib": r2(limit[key])},
                        reason=f"{where}: {key} is held near its commit of {commits[key]:.1f} GiB, and its allocations "
                               f"fail once it grows past the spare" if now else
                        f"{where}: {key} has room again from the {m['session_commit_floor_gib']:g} GiB session floor"
                        if by_floor else
                        f"{where} again: {key} may grow by that much" if engaged else
                        f"{where}: the reserve's limits are lifted, so {key} is no longer held")

    def reserve_tick(self, head):
        with self.lock:
            try:
                self.retry_lifts()
                if self.control:
                    self.apply_reserve(head)
            except Exception:
                if not self.reserve_broken:
                    self.log("commit reserve step failed, said once until it works again: "
                             + traceback.format_exc(limit=3).replace("\n", " | "))
                self.reserve_broken = True
                return
            if self.reserve_broken:
                self.log("commit reserve step works again")
                self.reserve_broken = False

    def lift_later(self, key, job, s=None, own=False):
        for i, (_, j, _, was_own) in enumerate(self.pending_lifts):
            if j is job:
                if own and not was_own:
                    self.pending_lifts = self.pending_lifts[:i] + ((key, job, s, True),) + self.pending_lifts[i + 1:]
                return
        self.pending_lifts = self.pending_lifts + ((key, job, s, own),)

    def drop_lift(self, job, why=None):
        left = tuple(e for e in self.pending_lifts if e[1] is not job)
        if why and len(left) < len(self.pending_lifts):
            self.log(f"gave up lifting the limits of {next(e[0] for e in self.pending_lifts if e[1] is job)}: {why}")
        self.pending_lifts = left

    def retry_lifts(self, last=False):
        keep = []
        for key, job, s, own in self.pending_lifts:
            if job.h is None:
                self.log(f"gave up lifting the limits of {key}: its job handle is closed")
                continue
            err = None
            try:
                job.set_limits(clear_mem=True, clear_pids=s is not None)
                got = job.limits()
                if got["mem_max_bytes"] or (s is not None and got["pids_max"]):
                    err = "the limits read back as still set"
                if own:
                    job.set_cpu()
                    mr_io = getattr(self, "_mr_io_capped", None)
                    if hasattr(job, "set_io_rate") and ((mr_io and key in mr_io) or self.disk_capped == key):
                        job.set_io_rate(None)
                        if mr_io:
                            mr_io.discard(key)
                        if self.disk_capped == key:
                            self.disk_capped = None
            except OSError as e:
                err = str(e)
            if err is None:
                self.log(f"the limits of {key} are lifted on a later try")
                if s is None:
                    self.root_mem_gib = None
                else:
                    s.limits = {"processes": None, "commit_gib": None}
            else:
                try:
                    empty = job.accounting()["active"] == 0
                except OSError:
                    empty = False
                if not empty and not last:
                    keep.append((key, job, s, own))
                    continue
                self.log(f"gave up lifting the limits of {key}: " + (
                    "its job holds no process any more" if empty else f"the daemon is stopping ({err})"))
            if own:
                job.close()
        self.pending_lifts = tuple(keep)

    def set_world(self, n, reason):
        new_world = max(1, min(wj.NCPU, int(n)))
        new_mask = sum(1 << i for i in range(wj.NCPU - new_world, wj.NCPU)) if new_world < wj.NCPU else None
        mask = new_mask or (1 << wj.NCPU) - 1
        wj.set_job_affinity(self.root, mask)
        # Commit in-memory state only after root kernel write succeeds.
        self.world = new_world
        self.mask = new_mask
        for s in self.sessions.values():
            if s.desktop:
                try:
                    wj.set_job_affinity(s.job, mask)
                except OSError as e:
                    self.log(f"affinity for {s.key} failed: {e}")
        if self.probe_proc and self.probe_proc.poll() is None:
            if not self.probe_job:
                pj = wj.Job.create()
                try:
                    pj.assign(self.probe_proc.pid)
                    wj.set_job_affinity(pj, mask)
                    self.probe_job = pj
                except OSError as e:
                    pj.close()
                    self.log(f"probe job affinity failed: {e}")
            else:
                try:
                    wj.set_job_affinity(self.probe_job, mask)
                except OSError as e:
                    self.log(f"probe job affinity failed: {e}")
        self.decide("affinity", "AllAgents", requested=hex(mask), readback=hex(self.root.extended().Basic.Affinity),
                    reason=f"world = {self.world} of {wj.NCPU} logical CPUs, {reason}")
        if self.control:
            if self._is_active_mr():
                self._mr_reapply_now()
            else:
                self.apply_cap("world", f"cap {self.cap.cap:.0f}% of {self.world} CPUs")
                self.allocate()

    def provider(self, name):
        p = self.providers.get(name)
        if p is None:
            try:
                job = wj.Job.create(self.jobname("p", name))
            except wj.JobTaken as e:
                self.decide("provider_refused", name, readback={"pids": e.pids}, error=str(e), reason=taken_reason(e))
                raise
            job.set_cpu()
            p = self.providers[name] = {"name": name, "job": job, "paused": False}
        return p

    def session(self, provider, name, cls):
        key = f"{provider}/{name}"
        s = self.sessions.get(key)
        if s is None:
            self.provider(provider)
            try:
                job = wj.Job.create(self.jobname("s", provider, name))
            except wj.JobTaken as e:
                self.decide("session_refused", key, readback={"pids": e.pids}, error=str(e), reason=taken_reason(e))
                raise
            job.set_cpu()
            s = self.sessions[key] = Session(provider, name, cls, job)
            self.log(f"new session {key} class {cls}")
        return s

    def set_provider_paused(self, name, paused):
        p = self.provider(name)
        before = p["job"].cpu()
        err = None
        try:
            if paused:
                p["job"].set_cpu_rate(1)
            else:
                p["job"].set_cpu()
            p["paused"] = paused
        except OSError as e:
            err = str(e)
        self.decide("provider_pause" if paused else "provider_resume", name, before.get("mode"),
                    "rate 1" if paused else "none", p["job"].cpu().get("mode"), err,
                    "Stan paused the provider: CPU rate 1/10000, processes stay alive" if paused else "resumed")
        budget = self._current_desktop_budget()
        for s in [x for x in self.sessions.values() if x.provider == name]:
            if s.desktop:
                self.apply_session(s, self.desktop_want(s, self.alloc.caps.get(s.key), budget), budget)
            else:
                self.hold_outside(s, p["paused"] or s.paused or (s.cls != "exempt" and self.ladder_paused(s.key)))
        return err

    def hold_outside(self, s, held):
        err = None
        for r in [r for r in self.live.values() if r.state == "running"] + self.lingering:
            if (s is None or r.session is s) and getattr(r, "outside", False) and r.job:
                try:
                    r.job.set_cpu_rate(1) if held else r.job.set_cpu()
                except OSError as e:
                    err = err or str(e)
        return err

    def apply_session(self, s, want, budget):
        err = None
        job_err = None
        try:
            if want == "paused":
                s.job.set_cpu_rate(1)
            elif want is None:
                s.job.set_cpu()
            elif want[0] == "abs":
                s.job.set_cpu(max_cores=want[1])
            else:
                s.job.set_cpu(max_cores=want[1] * wj.NCPU)
        except OSError as e:
            job_err = str(e)
            err = job_err
        err = self.hold_outside(s, want == "paused" or self.providers[s.provider]["paused"]) or err
        try:
            rb = s.job.cpu()
        except OSError as e:
            rb = {}
            err = err or str(e)
        before, s.applied = s.applied, (s.applied if job_err else want)
        shown = lambda v: v if not isinstance(v, tuple) else f"{v[1] * (1 if v[0] == 'abs' else budget):.2f} cores"
        self.ledger.decision("session_cap", s.key, shown(before), shown(want), rb.get("mode"), err,
                             ("exempt: no session cap" if s.cls == "exempt" else f"weighted max-min, class {s.cls}") +
                             (", nested job" if s.nested else ", desktop job" if s.desktop else ""),
                             self._active_policy_version())
        return err

    # ---- 1 Hz control loop -----------------------------------------------------------------------------------
    def experience(self, now):
        o = self.cfg["observation"]
        inj = getattr(self, "inject", None)
        if inj and now < inj[0]:
            return inj[1], "injected"
        media = getattr(self, "media", None)
        if media and now - media["t"] <= o["sensor_valid_seconds"] and media["level"]:
            return ("ok" if media["level"] == "ok" else "degraded"), "media"
        probe_last = getattr(self, "probe_last", None)
        probe_levels = getattr(self, "probe_levels", ())
        if probe_last and now - self.probe_t <= o["sensor_valid_seconds"]:
            level = P.sustained(list(probe_levels))
            if level:
                return level, "probe"
        return None, None

    def _note_tick_discontinuity(self, now):
        """Reset elapsed-duration anchors after a sleep/hibernate gap (> 5 s)."""
        self.cap = replace(self.cap, healthy_since=None, fall_quiet_since=None)
        if self.mem.since is not None:
            self.mem = replace(self.mem, since=now)
        if self.disk.since is not None or self.disk.calm_since is not None:
            self.disk = replace(self.disk, since=now if self.disk.since is not None else None, calm_since=None)
        act = getattr(self, "_abs_act", None)
        if act is not None and hasattr(act, "note_discontinuity"):
            act.note_discontinuity(now)

    def _build_fg_active(self, now, fg, mr_ctrl):
        input_age = sensors.last_input_age_s()
        voice_active = (now < getattr(self, "_voice_active_until", 0.0))
        if fg is None and input_age is None:
            # Fail-safe when both foreground window and last-input queries fail.
            return True
        if voice_active or now < getattr(self, "_fg_event_wake_until", 0.0) or (input_age is not None and input_age <= 1.5):
            return True
        if fg and fg.get("exe") and fg["exe"].lower() in _FG_EXEMPT_IMAGES and fg.get("pid"):
            pid = int(fg["pid"])
            exe = fg["exe"]
            cmdline = _safe_cmdline(pid) if exe.lower() in ("chrome.exe", "chrome_proxy.exe") else ""
            fp = EP.ProcessDescriptor(pid=pid, ppid=None, exe=exe, cmdline=cmdline, input_active=False)
            dec = EP.classify_tree([fp]).get(pid)
            if dec is not None and dec.exempt and dec.outside_all_agents:
                return True
        return False

    def tick(self, prev):
        t_start = time.monotonic()
        avail = head = busy = None
        try:
            perf = wj.performance_info()
            avail = perf["available"] / GiB
            head = (perf["commit_limit"] - perf["commit_total"]) / GiB
            busy = self.busy_fn()
            self.last_core_ok = t_start
        except OSError as e:
            self.log(f"core telemetry failed: {e}")
        t_core = time.monotonic()
        self.reserve_tick(head)
        t_res = time.monotonic()
        root_acc = self.root.accounting()
        t_root = time.monotonic()
        cpu_s = root_acc["cpu_s"]
        fg = sensors.foreground()
        reading = self.read_disk()
        t_disk = time.monotonic()
        dt = max(1e-3, t_root - prev[0])
        tree = min(float(wj.NCPU), max(0.0, (cpu_s - prev[1]) / dt))
        need_probe_restart = False
        mr_step_err = None
        with self.lock:
            t_lock_acq = time.monotonic()
            if dt > 5.0 and prev[0] > 0:
                self._note_tick_discontinuity(t_lock_acq)
            outside = collections.Counter()
            for r in self.live.values():
                if getattr(r, "outside", False) and r.job and r.state == "running":
                    outside[r.session.key] += r.job.accounting()["cpu_s"]
            io = {"AllAgents": root_acc.get("io_read_bytes", 0) + root_acc.get("io_write_bytes", 0)}
            session_io_rw = {}
            session_t = {}
            for s in self.sessions.values():
                acc = s.job.accounting()
                t_s = time.monotonic()
                session_t[s.key] = t_s
                rb, wb = acc.get("io_read_bytes", 0), acc.get("io_write_bytes", 0)
                io[s.key] = rb + wb
                session_io_rw[s.key] = (rb, wb)
                a = s.cpu_s = acc["cpu_s"] + s.outside_done_s + outside[s.key]
                s.usage = min(float(wj.NCPU), max(0.0, (a - s.prev[1]) / max(1e-3, t_s - s.prev[0]))) if s.prev else 0.0
                s.prev = (t_s, a)
            self.pool_cores = min(float(wj.NCPU), tree + sum(x.usage for x in self.sessions.values() if x.desktop and x.cls != "exempt"))
            for r in list(self.live.values()):
                if r.state == "running" and r.job:
                    try:
                        r.commit_gib = r.job.memory_usage()[0] / GiB
                    except OSError:
                        pass
                elif r.state == "adopted":
                    if wj.has_exited(r.handle):
                        self.end_adopted(r)
                    else:
                        m = wj.process_memory(r.pid)
                        r.commit_gib = m[0] / GiB if m else 0.0
            for r in list(self.lingering):
                if r.job.accounting()["active"] == 0:
                    r.job.close()
                    self.lingering.remove(r)
            stop = getattr(self, "stop", None)
            if stop is not None and not stop.is_set() and self.probe_enabled and self.probe_proc and self.probe_proc.poll() is not None:
                need_probe_restart = True
            now_lock = time.monotonic()
            level, kind = self.experience(now_lock)
            w = self.cfg["memory"]["commit_fall_window_seconds"]
            self.commit_readings = [r for r in self.commit_readings if r[0] >= now_lock - w] + (
                [(now_lock, head)] if head is not None else [])
            s = P.Sample(t=now_lock, age_s=now_lock - self.last_core_ok, cpu_busy=busy, pool_cores=self.pool_cores,
                         available_gib=avail, commit_headroom_gib=head,
                         commit_fall_gib_per_min=P.commit_fall_rate(self.commit_readings, w), experience=level,
                         experience_kind=kind, pool_priority=self.pool_priority_readback, ncpu=self.world,
                         machine_cpus=wj.NCPU)
            disk_now = self.disk_observe(now_lock, io, reading)
            members = self.members()
            mem = {pid: wj.process_memory(pid) for pid in members}
            self.agents_gib = sum(m[0] for m in mem.values() if m) / GiB
            self.end_exemptions()
            before = self.effective_cap()
            if self.quiet:
                self.quiet.update(time.time(), self.cap.cap, busy)
            mr_dec = mr_plan = mr_sanitized = None
            mr_ctrl = getattr(self, "_mr_ctrl", None)
            run_mr = mr_ctrl is not None and (self.control or self.shadow_mode)
            if mr_ctrl is not None:
                live_sess = set(self.sessions)
                for stale_k in [k for k in self._mr_io_totals if k not in live_sess]:
                    self._mr_io_totals.pop(stale_k, None)
            if run_mr:
                try:
                    from .multires_daemon_adapter import readings_to_sample, session_to_task
                    fg_active = self._build_fg_active(now_lock, fg, mr_ctrl)
                    obs_valid_s = self.cfg["observation"]["sensor_valid_seconds"]
                    fresh_probe = (self.probe_last
                                   if self.probe_last and now_lock - self.probe_t <= obs_valid_s else None)
                    mr_sample = readings_to_sample(
                        t=now_lock, dt=dt, ncpu=self.world, machine_cpus=wj.NCPU,
                        cpu_busy=busy, pool_cores=self.pool_cores,
                        avail_ram_gib=avail, commit_headroom_gib=head,
                        commit_fall_gib_per_min=s.commit_fall_gib_per_min,
                        probe=fresh_probe, probe_t=self.probe_t if fresh_probe else None, disk_reading=disk_now,
                        foreground=fg, fg_active=fg_active, agent_io_share=self.disk_share,
                    )
                    mr_tasks = []
                    for k, sess in self.sessions.items():
                        if sess.cls == "exempt":
                            continue
                        rb, wb = session_io_rw.get(k, (0, 0))
                        t_s = session_t.get(k, now_lock)
                        prev_io = self._mr_io_totals.get(k)
                        self._mr_io_totals[k] = (t_s, rb, wb)
                        dt_io = max(1e-3, t_s - prev_io[0]) if prev_io else None
                        io_mib = (((rb - prev_io[1]) + (wb - prev_io[2])) / MiB / dt_io
                                  if dt_io and rb >= prev_io[1] and wb >= prev_io[2] else 0.0)
                        wr_mib = ((wb - prev_io[2]) / MiB / dt_io if dt_io and wb >= prev_io[2] else 0.0)
                        try:
                            ram_gib = sum(mem[p][0] for p in sess.job.pids() if mem.get(p)) / GiB
                        except OSError:
                            ram_gib = 0.0
                        is_braked = (k in getattr(mr_ctrl, "brakes", {})
                                     or (self._abs_act is not None and not self.shadow_mode
                                         and self._abs_act.is_modulating(k)))
                        if not (sess.usage > 0.05 or io_mib >= 0.5 or ram_gib >= 1.0 or is_braked):
                            continue
                        mr_tasks.append(session_to_task(k, {
                            "usage": sess.usage, "ram_gib": ram_gib, "io_mib_s": io_mib,
                            "write_mib_s": wr_mib, "cls": sess.cls, "t_last": sess.t_last,
                        }, now=now_lock))
                    mr_queued = [
                        session_to_task(r.session.key, {
                            "task_id": r.run_id, "session_id": r.session.key,
                            "usage": 0.0, "ram_gib": getattr(r, "est_gib", 0.0) or 0.0,
                            "cls": r.session.cls, "est_s": getattr(r, "est_s", None),
                            "enqueue_t": getattr(r, "t_request", now_lock),
                        }, now=now_lock)
                        for r in self.queue
                    ]
                    mr_dec = mr_ctrl.step(mr_sample, mr_tasks, mr_queued)
                    mr_plan = self._mr_translator.translate(mr_dec, machine_cpus=wj.NCPU, ncpu=self.world)
                    ram_short = ((avail is not None and avail < mr_ctrl.c.ram_target_gib + mr_ctrl.c.ram_admit_margin_gib)
                                 or (head is not None and head < mr_ctrl.c.commit_target_gib))
                    if self._abs_act is not None and not self.shadow_mode:
                        mr_sanitized = self._abs_act.update_targets(
                            now_lock, mr_dec, mr_tasks,
                            io_rate_supported=self._mr_translator.is_io_rate_supported(),
                            ram_short=ram_short,
                        )
                    else:
                        mr_sanitized = {tid: (vars(a) if hasattr(a, "__dict__") else dict(a))
                                        for tid, a in mr_dec.actions.items()}
                    self._mr_last_dec = mr_dec
                    self._mr_last_plan = mr_plan
                    self._mr_last_sanitized = dict(mr_sanitized or {})
                except Exception as exc:
                    mr_step_err = str(exc)
                    self.log(f"mr_headway step failed: {exc}")
            # Failure/recovery hysteresis: hold last MR decision for transient blips; switch to Policy 7 only after
            # MR_FALLBACK_AFTER_FAILS consecutive failures, and require MR_RECOVER_AFTER_OKS successes to switch back.
            active_mr_cfg = (mr_ctrl is not None and getattr(self, "policy_engine", "policy7") == "mr_headway"
                             and not getattr(self, "shadow_mode", False))
            if mr_step_err is not None:
                self._mr_ok_streak = 0
                self._mr_fail_streak = getattr(self, "_mr_fail_streak", 0) + 1
                if not getattr(self, "_mr_step_broken", False):
                    try:
                        self.decide("mr_step_failed", "AllAgents", error=mr_step_err,
                                    reason=("MR-Headway step failed; holding last caps safely"
                                            if active_mr_cfg and self.control
                                            else "MR-Headway shadow step failed"),
                                    policy_version=MR_VERSION)
                        self._mr_step_broken = True
                    except Exception as log_exc:
                        self.log(f"recording mr_step_failed failed: {log_exc}")
                if (active_mr_cfg and self.control and not getattr(self, "_mr_fallback_p7", False)
                        and self._mr_fail_streak >= MR_FALLBACK_AFTER_FAILS):
                    self._mr_fallback_p7 = True
                    try:
                        self.decide("mr_fallback_policy7", "AllAgents", error=mr_step_err,
                                    reason=f"MR-Headway failed {self._mr_fail_streak} consecutive ticks; "
                                           f"falling back to Policy 7 with recovery hysteresis",
                                    policy_version=P.POLICY_VERSION)
                    except Exception as log_exc:
                        self.log(f"recording mr_fallback_policy7 failed: {log_exc}")
            elif run_mr:
                self._mr_fail_streak = 0
                if getattr(self, "_mr_fallback_p7", False):
                    self._mr_ok_streak = getattr(self, "_mr_ok_streak", 0) + 1
                    if self._mr_ok_streak >= MR_RECOVER_AFTER_OKS:
                        self._mr_fallback_p7 = False
                        self._mr_ok_streak = 0
                        try:
                            self.decide("mr_step_recovered", "AllAgents",
                                        reason=f"MR-Headway succeeded {MR_RECOVER_AFTER_OKS} consecutive ticks; resumed",
                                        policy_version=MR_VERSION)
                            self._mr_step_broken = False
                        except Exception as log_exc:
                            self.log(f"recording mr_step_recovered failed: {log_exc}")
                elif getattr(self, "_mr_step_broken", False):
                    try:
                        self.decide("mr_step_recovered", "AllAgents",
                                    reason="MR-Headway step recovered", policy_version=MR_VERSION)
                        self._mr_step_broken = False
                    except Exception as log_exc:
                        self.log(f"recording mr_step_recovered failed: {log_exc}")
            if self.control:
                if self._is_active_mr() and mr_ctrl is not None:
                    use_dec = mr_dec if mr_dec is not None else getattr(self, "_mr_last_dec", None)
                    use_san = (mr_sanitized if mr_dec is not None else getattr(self, "_mr_last_sanitized", None)) or {}
                    if use_dec is not None:
                        voice_now = (now_lock < getattr(self, "_voice_active_until", 0.0))
                        pool_budget = self._mr_update_cpu_headroom(now_lock, busy, use_dec, level, kind, voice_now)
                        adm_reason = ("MR_STEP_HELD" if mr_dec is None
                                      else ("DEGRADED_TELEMETRY" if busy is None else MR_VERSION))
                        mode_name = "UNKNOWN" if busy is None else "MR_HEADWAY"
                        self.cap = replace(self.cap, mode=mode_name, admission_open=use_dec.admission_open,
                                           admission_reason=adm_reason)
                        self._mr_apply_actions(now_lock, use_san, use_dec, mem, pool_budget=pool_budget)
                        if mr_dec is not None:
                            for ev in self._filter_mr_events(mr_dec.events or (), use_san):
                                self.decide(ev.get("kind") or "mr_event", ev.get("target") or "pool",
                                            readback=ev.get("readback"), reason=ev.get("reason") or "",
                                            policy_version=MR_VERSION)
                    else:
                        # No prior MR decision exists yet: hold safely until fallback threshold trips.
                        self.cap = replace(self.cap, mode="UNKNOWN", admission_reason="MR_STEP_FAILED")
                    self.nice_sweep(members)
                else:
                    self.cap, d = P.cap_step(self.cap, s, self.cfg)
                    if d or before != self.effective_cap() or getattr(self, "retry_cpu", False):
                        self.apply_cap(d["kind"] if d else "budget", d["reason"] if d else
                                       ("Lumen " + self.quiet.reason if self.quiet else "CPU limit retry"))
                    self.mem, d = P.memory_step(self.mem, s, self.agents_gib, self.cfg)
                    if d:
                        self.decide(d["kind"], "agent memory", requested={"rung": d["rung"]}, reason=d["reason"])
                    self.memory_ladder(mem, now_lock)
                    self.disk_tick(now_lock, disk_now)
                    self.allocate()
                    self.nice_sweep(members)
            if self.quiet:
                self.quiet.report(self, time.time())
            self.sample = s
            self_cpu = _self_cpu_s()
            daemon_cpu_cores = None
            prev_sc = getattr(self, "_self_cpu_prev", None)
            if self_cpu is not None and prev_sc is not None and dt > 0:
                daemon_cpu_cores = round(max(0.0, self_cpu - prev_sc) / dt, 3)
            if self_cpu is not None:
                self._self_cpu_prev = self_cpu
            active_mr = self._is_active_mr()
            mr_caps = getattr(self, "_mr_session_caps", {}) if active_mr else None
            row_cap = self.active_pool_cap_percent() if self.control else self.effective_cap()
            row = {"t": time.time(), "mode": self.cap.mode if self.control else "ROLLED_BACK", "cap": row_cap,
                   "cpu_busy": busy, "pool_cores": round(self.pool_cores, 2), "available_gib": avail,
                   "commit_headroom_gib": head, "experience": f"{level or '-'}/{kind or '-'}", "probe": self.probe_last,
                   "daemon_cpu_cores": daemon_cpu_cores,
                   "sessions": {k: [round(x.usage, 2), mr_caps.get(k) if active_mr else self.alloc.caps.get(k)]
                                for k, x in self.sessions.items()},
                   "apps": self.apps_rows, "foreground": fg}
            if mr_ctrl is not None and mr_dec is not None:
                bp_row = BP.translate_backpressure(
                    mr_dec, plan=mr_plan,
                    abs_actuator=(None if self.shadow_mode else self._abs_act),
                )
                mr_payload = {
                    "k_io": mr_dec.limits.get("K_io"), "k_write": mr_dec.limits.get("K_write"),
                    "k_mem": mr_dec.limits.get("K_mem"), "h_cpu": mr_dec.scores.get("h_cpu"),
                    "h_io_eff": mr_dec.scores.get("h_io_eff"), "h_flush": mr_dec.scores.get("h_flush"),
                    "h_mem": mr_dec.scores.get("h_mem"), "pool_cap_cores": self._mr_pool_cap_cores,
                    "h_mem_capacity": mr_dec.scores.get("h_mem_capacity"),
                    "h_mem_bandwidth": mr_dec.scores.get("h_mem_bandwidth"),
                    "mem_bandwidth_observed": mr_dec.scores.get("mem_bandwidth_observed"),
                    "voice_active": (now_lock < getattr(self, "_voice_active_until", 0.0)),
                    "abs_active": bp_row.abs_active, "events": [e["kind"] for e in mr_dec.events],
                    "recommended_workers": bp_row.recommended_workers, "pressure_channel": bp_row.pressure_channel,
                }
                row["mr_shadow" if self.shadow_mode else "mr_active"] = mr_payload
            fall = s.commit_fall_gib_per_min
            if fall is not None and fall >= FALL_RECORD_GIB_PER_MIN:
                row["commit_fall"] = round(fall, 2)
            if self.disk_recorded() or self.disk_tracker.episode:
                row["disk"] = self.disk_row(now_lock)
            if hasattr(self.disk_tracker, "project_live"):
                row = self.disk_tracker.project_live(row)
            else:
                row = self.disk_tracker.project(row)
            if self.outside_fresh:
                out = self.outside
                row["outside"] = None if isinstance(out, dict) and "error" in out else out
                self.outside_fresh = False
            if self.gpu_fresh:
                row["gpu"], self.gpu_fresh = self.gpu, False
            if self.census_fresh:
                if self.census:
                    row["census"] = self.census
                self.census_fresh = False
            self.history.append({"t": row["t"], "cap": row_cap if self.control else None, "pool": row["pool_cores"],
                                 "p95": (self.probe_last or {}).get("lag_p95_ms"),
                                 "level": row["experience"].split("/", 1)[0] if row.get("disk_episode") else level,
                                 "sessions": {k: round(x.usage, 2) for k, x in self.sessions.items()}})
        t_lock_done = time.monotonic()
        if need_probe_restart and not self.stop.is_set():
            self.log("probe exited; restarting it")
            self.start_probe()
        self.ledger.sample(row)
        t_end = time.monotonic()
        if t_end - t_start >= getattr(self, "tick_stall_warn_s", 2.0):
            self.log(
                f"tick stall warning: total={t_end - t_start:.2f}s "
                f"(core={t_core - t_start:.2f}s, reserve={t_res - t_core:.2f}s, "
                f"disk={t_disk - t_res:.2f}s, lock_wait={t_lock_acq - t_disk:.2f}s, "
                f"lock_hold={t_lock_done - t_lock_acq:.2f}s, ledger={t_end - t_lock_done:.2f}s)"
            )
        return t_root, cpu_s

    def allocate(self):
        budget = self.effective_cap() / 100 * self.world
        weights = self.cfg["cpu"]["allocation_weights"]
        active = {k: {"allocation_weight": weights.get(s.cls, 5), "usage": s.usage,
                      "paused": s.paused or self.ladder_paused(k) or self.providers[s.provider]["paused"]}
                  for k, s in self.sessions.items()
                  if s.cls != "exempt" and (s.usage > 0.05 or (s.live_runs and not s.desktop))}
        if self.allocator_on:
            self.alloc, _ = P.allocate(self.alloc, budget, active, self.cfg)
        else:
            self.alloc = P.AllocState()
        for k, s in self.sessions.items():
            cap = self.alloc.caps.get(k) if k in active else None
            if s.cls == "exempt":
                want = "paused" if s.paused or self.providers[s.provider]["paused"] else None
            elif s.desktop:
                want = self.desktop_want(s, cap, budget)
            elif s.paused or self.ladder_paused(k):
                want = "paused"
            else:
                want = None if cap is None or cap >= 0.98 * budget else ("rel", round(cap / budget, 3))
            same = want == s.applied or (isinstance(want, tuple) and isinstance(s.applied, tuple)
                                         and abs(want[1] - s.applied[1]) < (0.02 * budget if s.desktop else 0.02))
            if (s.desktop and isinstance(s.applied, tuple) and s.applied[1] > budget) or not same:
                self.apply_session(s, want, budget)

    def set_exempt(self, s, minutes, reason):
        if s.cls != "exempt":
            s.cls_before = s.cls
        s.exempt_until = time.time() + minutes * 60
        until = time.strftime("%H:%M", time.localtime(s.exempt_until))
        self.decide("session_class", s.key, s.cls_before, "exempt", f"until {until}", None,
                    f"{reason} for {minutes:g} minutes: no session cap, queue gates skipped, new runs outside the pool")
        s.cls = "exempt"
        self.end_memory_pause(s.key, "Stan exempted the session")
        self._restore_session_io_overrides(s)

    def _restore_session_io_overrides(self, s):
        if not hasattr(s.job, "pids"):
            return
        try:
            pids = s.job.pids()
        except OSError:
            return
        mr_prio = getattr(self, "_mr_io_prio_pids", None)
        reg = getattr(self, "_pid_registry", None)
        lifted = []
        for pid in pids:
            if (mr_prio and pid in mr_prio) or pid in self.io_override:
                if reg is not None and pid in reg:
                    reg.restore_pid(pid, self.agent_io)
                else:
                    wj.set_io_priority(pid, self.agent_io)
                if mr_prio:
                    mr_prio.pop(pid, None)
                lifted.append(pid)
        if lifted:
            lifted_set = set(lifted)
            self.io_override = {p: v for p, v in self.io_override.items() if p not in lifted_set}

    def end_exemptions(self):
        for s in self.sessions.values():
            if s.cls == "exempt" and time.time() >= s.exempt_until:
                s.cls, s.exempt_until = s.cls_before or "normal", None
                self.decide("session_class", s.key, "exempt", s.cls, s.cls, None,
                            "exemption ended; runs already started outside the pool stay there until they end")

    def memory_ladder(self, mem, now):
        m = self.cfg["memory"]
        for pid in self.trimmed.keys() - mem.keys():
            del self.trimmed[pid]
        if self.mem.rung >= 1 and m["pressure_trim"]:
            freed = n = 0
            for pid, x in sorted(mem.items(), key=lambda kv: -(kv[1][1] if kv[1] else 0)):
                if x and now - self.trimmed.get(pid, -1e9) >= m["pressure_trim_spacing_seconds"]:
                    self.trimmed[pid] = now
                    got = wj.trim_working_set(pid)
                    if got is not None:
                        freed, n = freed + got, n + 1
            if n:
                self.trimmed_gib += freed / GiB
                self.decide("memory_trim", "agent processes", requested=n, readback=round(freed / GiB, 2),
                            reason=f"{n} working sets trimmed, {freed / GiB:.2f} GiB out of RAM; their commit stays")
        if self.mem.rung >= 2:
            for k in sorted(self.mem_paused):
                x = self.sessions.get(k)
                try:
                    pids = x.job.pids() if x is not None else []
                except OSError:
                    continue
                if any(mem.get(p) is None for p in pids):
                    continue
                if not sum(mem[p][0] for p in pids):
                    self.end_memory_pause(k, "the paused session holds no private commit any more"
                                          if x is not None else "the session ended")
        if self.mem.rung >= 2 and not self.mem_paused:
            held = {}
            for k, x in self.sessions.items():
                if x.cls == "exempt" or x.paused:
                    continue
                try:
                    pids = x.job.pids()
                except OSError:
                    continue
                got = sum(mem[p][0] for p in pids if mem.get(p))
                if got:
                    held[k] = got
            if held:
                k = max(held, key=held.get)
                self.mem_paused.add(k)
                self.decide("memory_pause", k, requested="rate 1", readback=round(held[k] / GiB, 2),
                            reason="memory pressure lasted: the session holding the most private commit is paused, "
                                   "and its processes keep their memory")
        elif self.mem.rung < 2 and self.mem_paused:
            why = "memory pressure over" if self.mem.since is None else "pressure_pause turned off"
            for k in sorted(self.mem_paused):
                self.end_memory_pause(k, why)

    def end_memory_pause(self, key, why):
        if key in self.mem_paused:
            self.mem_paused.discard(key)
            self.decide("memory_resume", key, reason=why)

    def ladder_paused(self, key):
        return key in getattr(self, "mem_paused", ()) or key in getattr(self, "disk_paused", ())

    # ---- disk stalls (P.disk_step) ---------------------------------------------------------------------------
    def read_disk(self):
        if getattr(self, "disk_async", False):
            latest = getattr(self, "disk_latest", None)
            if latest is None:
                return None
            if len(latest) == 4:
                seq, mono_t, reading, paired = latest
            else:
                seq, mono_t, reading = latest
                paired = None
            if seq == getattr(self, "_disk_last_seq", 0):
                return None
            if time.monotonic() - mono_t > getattr(self, "disk_stale_seconds", 3.5):
                return None
            self._disk_last_seq = seq
            self._last_disk_storage = paired
            return reading
        r = self.disk_reader
        if r is None:
            return None
        try:
            return r.read()
        except Exception as e:
            r.error = str(e)
            return None

    def disk_observe(self, now, io, reading):
        d = self.cfg["disk"]
        keep = d["share_seconds"]
        deltas = {k: (v - self.io_totals[k] if k in self.io_totals and v >= self.io_totals[k] else 0)
                  for k, v in io.items()}
        self.io_totals = io
        desk = {k for k, x in self.sessions.items() if x.desktop}
        agent = deltas.get("AllAgents", 0) + sum(b for k, b in deltas.items() if k in desk)
        fresh = lambda rows: [r for r in rows if now - r[0] < keep]  # noqa: E731
        self.io_agent_rows = fresh(self.io_agent_rows) + [(now, agent)]
        self.io_session_rows = fresh(self.io_session_rows) + [(now, {k: b for k, b in deltas.items()
                                                                    if k != "AllAgents" and b})]
        self.io_outside_rows = fresh(self.io_outside_rows)
        self.io_outside_top = fresh(self.io_outside_top)
        self.io_outside_detail = fresh(self.io_outside_detail)
        self.io_outside_system = fresh(self.io_outside_system)
        self.disk_reading = reading
        self.disk_worst = P.worst_disk(reading["disks"], d) if reading else (None, None, None)
        self.disk_levels = fresh(self.disk_levels) + [(now, self.disk_worst[2])]
        self.disk_level = P.disk_experience(self.disk_levels, now, d)
        self.disk_cap_failed = self.disk_cap_failed & set(self.sessions)
        _, agent, outside = P.io_share(self.io_agent_rows, self.io_outside_rows, now, keep)
        # the bytes of an exempt or paused session count against the agents: a step cannot reach it, and a step on
        # another session would not take its I/O away
        self.disk_share = (None if outside is None or agent + outside <= 0
                           else min(1.0, sum(self.disk_sessions().values()) / (agent + outside)))
        return reading

    def disk_sessions(self):
        d = self.cfg["disk"]
        by = {}
        for _, row in self.io_session_rows:
            for k, b in row.items():
                by[k] = by.get(k, 0) + b
        return {k: by.get(k, 0) for k, x in self.sessions.items()
                if x.cls != "exempt" and not x.paused and not self.providers[x.provider]["paused"]
                and (d["rate_cap_iops"] is None or k not in self.disk_cap_failed)}

    def disk_tick(self, now, reading):
        d = self.cfg["disk"]
        # Retry any previously failed disk rate_cap lift even if rung already reached 0.
        if self.disk.rung == 0 and self.disk_capped is not None:
            self.disk_lift("rate_cap")
        top = P.top_outside(self.io_outside_top, now, d["share_seconds"])
        calm = self.disks_calm(reading)
        candidates = self.disk_sessions()
        jobs = {key: self.sessions[key].job for key in candidates}
        paired = getattr(self, "_last_disk_storage", None)
        self._last_disk_storage = None
        obs_reading = (dict(reading, _job_storage=paired)
                       if (reading is not None and paired is not None and "_job_storage" not in reading)
                       else reading)
        self.disk_attribution = self.disk_source.observe(now, obs_reading, jobs, (self.disk_worst or (None,))[0], d)
        self.disk, dec = P.disk_step(self.disk, now, self.disk_level, calm, self.disk_share, candidates,
                                     top, self.cfg, attribution=self.disk_attribution)
        if dec:
            self.disk_apply(dec)
        self.disk_follow()

    def disks_calm(self, reading):
        if not reading or not reading.get("disks") or reading.get("disk_counters_complete") is False:
            return False
        return all(P.disk_calm(window, self.cfg["disk"]) for window in reading["disks"].values())

    def disk_apply(self, dec):
        key, step, err = dec["target"], dec["step"], None
        s = self.sessions.get(key)
        if dec["kind"] == "disk_throttle":
            if step == "rate_cap":
                try:
                    s.job.set_io_rate(self.cfg["disk"]["rate_cap_iops"])
                    self.disk_capped = key
                except (OSError, AttributeError) as e:
                    err = str(e)
                    self.disk_cap_failed = self.disk_cap_failed | {key}
            elif step == "pause":
                self.disk_paused = self.disk_paused | {key}
            self.decide("disk_throttle", key, requested={"rung": dec["rung"], "step": step}, error=err,
                        reason=dec["reason"] + ("; the job refused the cap, so the very_low priority stays the step "
                                                "in effect" if err else ""))
            return
        for one in (("pause", "rate_cap", "priority") if step == "all" else (step,)):
            res = self.disk_lift(one)
            if res:
                err = err or res
        self.decide("disk_relief", key, requested={"rung": dec["rung"], "step": step}, error=err, reason=dec["reason"])

    def disk_follow(self):
        steps = P.disk_steps(self.cfg)[:self.disk.rung]
        s = self.sessions.get(self.disk.target)
        if "priority" not in steps or s is None:
            return
        try:
            pids = s.job.pids()
        except OSError:
            return
        new = [pid for pid in pids if pid not in self.io_override]
        reg = getattr(self, "_pid_registry", None)
        for pid in new:
            if wj.set_io_priority(pid, "very_low") and reg is not None:
                reg.set_io(pid, "very_low")
        if new:
            self.io_override = {**self.io_override, **{pid: "very_low" for pid in new}}

    def disk_lift(self, step):
        if step == "pause":
            self.disk_paused = frozenset()
            return None
        if step == "rate_cap" and self.disk_capped is not None:
            s = self.sessions.get(self.disk_capped)
            if s is not None:
                try:
                    s.job.set_io_rate(None)
                except OSError as e:
                    self.log(f"lifting the I/O rate cap of {self.disk_capped} failed: {e}")
                    return str(e)
            self.disk_capped = None
            return None
        if step == "priority":
            reg = getattr(self, "_pid_registry", None)
            for pid in list(self.io_override):
                if reg is not None and pid in reg:
                    reg.restore_pid(pid, self.agent_io)
                else:
                    wj.set_io_priority(pid, self.agent_io)
            self.io_override = {}
            return None
        return None

    def disk_reset(self, keep_agent_io=False):
        self.disk_lift("rate_cap")
        self.disk_paused, self.disk_cap_failed = frozenset(), frozenset()
        if keep_agent_io:
            reg = getattr(self, "_pid_registry", None)
            for pid in list(self.io_override):
                if reg is not None and pid in reg:
                    reg.restore_pid(pid, self.agent_io)
                else:
                    wj.set_io_priority(pid, self.agent_io)
        self.io_override = {}
        self.disk = P.DiskState()

    def disk_recorded(self):
        w = (self.disk_worst or (None, None, None))[1]
        return bool(self.disk.rung or self.disk.notes or physical_peak(self.disk_reading) or (w and (
            w["busy"] >= DISK_RECORD_BUSY or max(w["read_ms"], w["write_ms"]) >= DISK_RECORD_MS)))

    def disk_row(self, now=None):
        now = time.monotonic() if now is None else now
        name, w, lv = self.disk_worst or (None, None, None)
        row = {"disk": name, **({k: w[k] for k in ("busy", "read_ms", "write_ms", "queue", "reads_s", "writes_s",
                                                    "read_mib_s", "write_mib_s")} if w else {}),
               "modified_gib": (self.disk_reading or {}).get("modified_gib"), "level": lv,
               "experience": self.disk_level, "share": None if self.disk_share is None else round(self.disk_share, 3),
               "rung": self.disk.rung, "target": self.disk.target}
        row["calm"] = self.disks_calm(self.disk_reading)
        if self.control and self.disk_attribution:
            row["attribution"] = self.disk_attribution
        if self.disk.notes:
            row["note"] = self.disk.notes[0]
        row.update(self.disk_io_detail(now))
        reading = self.disk_reading or {}
        disks = reading.get("disks", {})
        if physical_peak(reading):
            row["physical"] = {k: dict(v) for k, v in disks.items()}
            row["physical_complete"] = reading.get("disk_counters_complete")
            row["io_scope"] = "logical_process_io_all_devices"
        return row

    def disk_io_detail(self, now):
        keep, out = self.cfg["disk"]["share_seconds"], {}

        def entries(top):
            return [{"name": k, "r_mib": round(r / MiB, 1), "w_mib": round(wr / MiB, 1), "procs": p}
                    for k, r, wr, p in top]
        top = P.io_detail(self.io_outside_detail, now, keep)
        if top:
            out["io_top"] = entries(top)
        if self.io_outside_detail:
            t, by = self.io_outside_detail[-1]
            last = P.io_detail([(t, by)], t, 1) if now - t <= IO_NOW_SECONDS else []
            if last:
                out["io_now"] = entries(last)
        system = [v for t, v in self.io_outside_system if 0 <= now - t < keep]
        if system:
            out["io_system"] = {"r_mib": round(sum(v[0] for v in system) / MiB, 1),
                                "w_mib": round(sum(v[1] for v in system) / MiB, 1)}
        free = self.disk_free
        if free and free[1] and now - free[0] <= DISK_FREE_KEEP:
            out["free_gib"] = dict(free[1])
        over = self.io_override
        if over:
            seen = 0
            for pid in over:
                try:
                    seen += wj.io_priority(pid) == "very_low"
                except Exception:
                    pass
            out["io_very_low"] = {"set": len(over), "seen": seen}
        return out

    def refresh_disk_free(self, now):
        if now - self.disk_free_tried < DISK_FREE_EVERY:
            return
        letters = dict.fromkeys(x.upper() for x in re.findall(r"([A-Za-z]):", (self.disk_worst or (None,))[0] or ""))
        if not letters:
            return
        self.disk_free_tried = now
        free = {}
        for x in letters:
            try:
                free[f"{x}:"] = round(shutil.disk_usage(f"{x}:\\").free / GiB, 1)
            except OSError:
                pass
        self.disk_free = (now, free)

    def desktop_want(self, s, cap, budget):
        if s.paused or self.ladder_paused(s.key) or self.providers[s.provider]["paused"]:
            return "paused"
        if not self.control or s.cls == "exempt":
            return None
        return "abs", round(budget if cap is None else min(cap, budget), 2)

    def tick_loop(self):
        prev = (time.monotonic(), self.root.accounting()["cpu_s"])
        while not self.stop.is_set():
            t0 = time.monotonic()
            try:
                prev = self.tick(prev)
            except Exception:
                self.log("tick failed: " + traceback.format_exc(limit=3).replace("\n", " | "))
            wait_fn = getattr(self, "_wait_tick", self.stop.wait)
            wait_fn(max(0.05, 1.0 - (time.monotonic() - t0)))

    def disk_loop(self):
        """Open and poll the disk reader off the 1 Hz control loop, pairing job storage counters on the same read."""
        said = False
        reader = None
        while not self.stop.is_set():
            try:
                reader = sensors.DiskReader().open()
                with self.lock:
                    self.disk_async = True
                    self.disk_latest = None
                    self._disk_last_seq = 0
                    self.disk_reader = reader
                self.log("disk readings: performance counters, every physical disk (async)")
                break
            except Exception as e:
                if not said:
                    self.log(f"disk readings failed to open, tried again each minute: {e}")
                    said = True
            if self.stop.wait(60.0):
                return
        if reader is None:
            return
        try:
            seq = 0
            if self.stop.wait(0.85):
                return
            while not self.stop.is_set():
                t0 = time.monotonic()
                try:
                    got = reader.read()
                except Exception as e:
                    reader.error = str(e)
                    got = None
                dur = time.monotonic() - t0
                self.disk_last_read_s = dur
                if dur >= 2.0:
                    self.log(f"disk_loop PDH read took {dur:.1f}s (off control thread)")
                if got is not None:
                    # Pair job storage totals immediately after PDH collect so async cadence matches attribution.
                    paired = None
                    try:
                        with self.lock:
                            cands = self.disk_sessions()
                            jobs = {k: self.sessions[k].job for k in cands}
                        totals = {}
                        for k, job in jobs.items():
                            need_en = self.disk_source.enabled.get(k) is not job
                            totals[k] = (job, *self.disk_source.totals(job, need_en))
                        paired = (time.monotonic(), totals)
                    except Exception:
                        pass
                    seq += 1
                    self.disk_latest = (seq, time.monotonic(), got, paired)
                if self.stop.wait(max(0.25, 0.85 - dur)):
                    return
        finally:
            try:
                reader.close()
            except Exception:
                pass
            with self.lock:
                if self.disk_reader is reader:
                    self.disk_reader = None

    # ---- fail-isolated rollback & shutdown -------------------------------------------------------------------
    def _release_all_actuators(self, *, restore_member_priority, keep_agent_io):
        errors = []
        self.mem, self.mem_paused = P.MemState(), set()
        try:
            self.disk_reset(keep_agent_io=keep_agent_io)
        except Exception as e:
            errors.append(("disk_reset", str(e)))
        if getattr(self, "_mr_ctrl", None) is not None:
            try:
                self._mr_reset(keep_agent_io=keep_agent_io)
            except Exception as e:
                errors.append(("mr_reset", str(e)))
        self.reserve_clamped, self.reserve_spare, self.reserve_engaged = frozenset(), None, False
        self.reserve_commits, self.reserve_failed = {}, frozenset()
        for p in self.providers.values():
            p["paused"] = False
        err = self.hold_outside(None, False)
        if err:
            errors.append(("hold_outside", str(err)))
        for s in [x for x in self.sessions.values() if x.desktop]:
            rb_lim = self.desktop_limits(s, False)
            if "error" in rb_lim:
                errors.append((f"desktop_limits({s.key})", str(rb_lim["error"])))
                self.lift_later(s.key, s.job, s)
        for s in list(self.sessions.values()):
            try:
                e = self.apply_session(s, None, 1)
                if e:
                    errors.append((f"apply_session({s.key})", str(e)))
            except Exception as exc:
                errors.append((f"apply_session({s.key})", str(exc)))
            if restore_member_priority:
                s.paused = False
            if s.desktop and restore_member_priority:
                self.desktop_priority(s, "normal")
        for name, p in list(self.providers.items()):
            try:
                p["job"].set_cpu()
            except OSError as e:
                errors.append((f"provider({name})", str(e)))
        try:
            self.root.set_cpu()
        except OSError as e:
            errors.append(("root.set_cpu", str(e)))
        try:
            self.root.set_limits(clear_mem=True)
            self.root_mem_gib = None
        except OSError as e:
            self.log(f"lifting AllAgents' memory limit failed: {e}")
            errors.append(("root.clear_mem", str(e)))
            self.lift_later("AllAgents", self.root)
            try:
                rb = self.root.limits()["mem_max_bytes"]
                self.root_mem_gib = rb / GiB if rb else None
            except OSError:
                pass
        if restore_member_priority:
            try:
                self.root.set_limits(priority="normal")
                self.pool_priority_readback = self.root.limits()["priority"]
            except OSError as e:
                errors.append(("root.priority", str(e)))
            try:
                self.restore_priority(self.members())
            except Exception as e:
                errors.append(("restore_priority", str(e)))
        try:
            self._restore_h1_demoted()
        except Exception as e:
            errors.append(("restore_h1", str(e)))
        bg_dem = getattr(self, "_bg_demoter", None)
        if bg_dem is not None:
            try:
                bg_dem.restore_all("actuators released")
            except Exception as e:
                errors.append(("restore_bg_apps", str(e)))
        return errors

    def rollback(self, why):
        self.control = False
        errors = self._release_all_actuators(restore_member_priority=True, keep_agent_io=False)
        try:
            wj.set_job_affinity(self.root, self.mask)
        except OSError as e:
            errors.append(("root.affinity", str(e)))
        err_text = "; ".join(f"{lbl}: {msg}" for lbl, msg in errors) if errors else None
        self.decide("rollback", "AllAgents", requested="no caps or memory limit, no desktop job limits, no commit "
                    "reserve limits, no disk steps, normal CPU, I/O and memory priority, " +
                    (f"affinity kept to the {self.world}-CPU demo world" if self.mask else "no affinity"),
                    readback=self.root.cpu().get("mode"),
                    error=err_text, reason=why)
        return [f"{lbl}: {msg}" for lbl, msg in errors]

    def shutdown(self):
        with self.lock:
            self.stop.set()
            wake = getattr(self, "_tick_wake", None)
            if wake is not None:
                wake.set()
            fg_watcher = getattr(self, "_fg_watcher", None)
            self._fg_watcher = None
            self.probe_enabled = False
            self.desktop_on = False
            self.control = False
            if self.quiet and getattr(self.quiet, "bridge", None) is not None and hasattr(self.quiet.bridge, "wake"):
                self.quiet.bridge.wake()
            errors = self._release_all_actuators(restore_member_priority=False, keep_agent_io=True)
            for _, msg in errors:
                self.log(f"shutdown cleanup failed: {msg}")
            err_text = "; ".join(f"{lbl}: {msg}" for lbl, msg in errors) if errors else None
            self.decide("shutdown", "AllAgents",
                        error=err_text,
                        reason="daemon stopping: caps, pauses, the memory limit, the "
                               "desktop jobs' process and memory limits, the commit reserve's limits and the disk "
                               "rule's steps removed, below_normal and the low I/O and memory priority kept so "
                               "leftover work still yields to the foreground")
            try:
                self.retry_lifts(last=True)
            except Exception as e:
                self.log(f"shutdown cleanup failed: {e}")
            if getattr(self, "deadman", None) is not None and not errors:
                self.deadman.bye()  # with errors the helper gets no goodbye and tries the lifts itself
            probe = self.probe_proc
            self.probe_proc = None
        if fg_watcher is not None:
            fg_watcher.stop()
        if probe:
            try:
                probe.kill()
            except OSError:
                pass
        time.sleep(0.3)
        os._exit(0)
