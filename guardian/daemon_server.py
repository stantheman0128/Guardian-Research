"""Admission loop, pipe run server, HTTP dashboard API with cookie auth, and control action mixin."""
import collections
import hashlib
import json
import math
import os
import secrets
import socket
import subprocess
import threading
import time
import traceback
import uuid
from dataclasses import replace
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from multiprocessing.connection import Listener
from pathlib import Path
from urllib.parse import parse_qs

from . import disk_episode
from . import policy as P
from . import winjob as wj
from .daemon_mr import mr_queue_order
from .multires_scheduler import VERSION as MR_VERSION
from .client import CLASSES, handshake, pipe_name, send_json
from .daemon_state import (
    CREATE_NEW_CONSOLE,
    CREATE_NO_WINDOW,
    PROVIDERS,
    Adopted,
    Cancelled,
    Run,
    SpawnError,
    describe,
    safe,
    taken_reason,
)

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard" / "guardian.html"
MAX_HTTP_WORKERS = 32
MAX_PIPE_WORKERS = 64


def _reject_non_finite(token):
    raise ValueError(f"non-finite JSON number not allowed: {token}")


class ServerMixin:
    """Mixin owning run admission, pipe server, state snapshot, and HTTP actions."""

    # ---- admission -------------------------------------------------------------------------------------------
    def admit_loop(self):
        while not self.stop.wait(0.25):
            with self.lock:
                self.admit_once(time.monotonic())

    def _use_mr_queue_dispatch(self):
        return bool(self._is_active_mr() and self.cfg["queue"]["order"] == "class_fifo")

    def _mr_queue_params(self):
        mc = getattr(getattr(self, "_mr_ctrl", None), "c", None)
        return (
            float(getattr(mc, "aging_tau_s", 2.0)),
            float(getattr(mc, "max_wait_s", 6.0)),
            int(getattr(mc, "srpt_ratio", 2)),
        )

    def admit_once(self, now):
        if not self.queue or self.sample is None:
            return
        unused = 0.0
        for r in self.live.values():
            if r.state in ("admitted", "running"):
                est = r.est_gib if math.isfinite(r.est_gib) and r.est_gib > 0 else 0.0
                unused += max(0.0, est - r.commit_gib)
        weights = self.cfg["cpu"]["allocation_weights"]
        waiting = [{"run": r, "cls": r.session.cls, "t_request": r.t_request, "est_s": r.est_s,
                    "share": r.session.cpu_s / weights.get(r.session.cls, 5)} for r in self.queue]
        if self._use_mr_queue_dispatch():
            tau, max_wait, srpt_ratio = self._mr_queue_params()
            rem = list(waiting)
            while rem:
                ordered = mr_queue_order(
                    rem, now, getattr(self, "_mr_queue_admit_idx", 0),
                    aging_tau_s=tau, max_wait_s=max_wait, srpt_ratio=srpt_ratio,
                )
                admitted_one = False
                for item in ordered:
                    run = item["run"]
                    rem.remove(item)
                    if run.cancelled:
                        if run in self.queue:
                            self.queue.remove(run)
                        run.admitted.set()
                        admitted_one = True
                        break
                    ok, reason = self.can_admit(run, now, unused)
                    if ok:
                        self.queue.remove(run)
                        run.state, run.reason = "admitted", ""
                        unused += run.est_gib if math.isfinite(run.est_gib) and run.est_gib > 0 else 0.0
                        if run.unprofiled:
                            self.last_launch = now
                            self.launch_starts.append(now)
                        if run.session.cls != "exempt":
                            self._mr_queue_admit_idx = getattr(self, "_mr_queue_admit_idx", 0) + 1
                        run.admitted.set()
                        admitted_one = True
                        break
                    elif reason != run.reason:
                        run.reason = reason
                        self.ledger.run_update(run.run_id, reason=reason)
                if not admitted_one:
                    break
            return
        for run in [x["run"] for x in P.queue_order(waiting, self.cfg["queue"]["order"], now)]:
            if run.cancelled:
                if run in self.queue:
                    self.queue.remove(run)
                run.admitted.set()
                continue
            ok, reason = self.can_admit(run, now, unused)
            if ok:
                self.queue.remove(run)
                run.state, run.reason = "admitted", ""
                unused += run.est_gib if math.isfinite(run.est_gib) and run.est_gib > 0 else 0.0
                if run.unprofiled:
                    self.last_launch = now
                    self.launch_starts.append(now)
                run.admitted.set()
            elif reason != run.reason:
                run.reason = reason
                self.ledger.run_update(run.run_id, reason=reason)

    def can_admit(self, run, now, unused):
        s = run.session
        if self.providers[s.provider]["paused"]:
            return False, "PROVIDER_PAUSED"
        if s.paused:
            return False, "SESSION_PAUSED"
        if s.cls == "exempt":
            return True, ""
        ok, reason, run.numbers = P.admission(run.est_gib, self.sample, unused, unused, self.cap, self.cfg, self.hold,
                                              agents_gib=self.agents_gib)
        if not ok:
            return False, reason
        if self.control and getattr(self, "quiet", None) and self.quiet.defer(run, now):
            return False, "NIGHT_PRESSURE: large command deferred up to 120 seconds"
        if run.unprofiled:
            window = self.cfg["unknown_work"]["initial_observation_seconds"]
            self.launch_starts = [t for t in self.launch_starts if now - t < window]
            ok, reason = P.launch_slot(now, self.launch_starts, self.last_launch, self.cfg)
            if not ok:
                return False, "LAUNCH_OBSERVATION: " + reason
        return True, ""

    # ---- pipe server -----------------------------------------------------------------------------------------
    def accept_loop(self):
        listener = Listener(pipe_name(self.instance), family="AF_PIPE")
        sem = threading.BoundedSemaphore(MAX_PIPE_WORKERS)
        while not self.stop.is_set():
            try:
                conn = listener.accept()
            except Exception as e:
                self.log(f"pipe accept failed: {e.__class__.__name__}")
                self.stop.wait(0.1)
                continue
            if not sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            def _worker(c=conn):
                try:
                    self.greet(c)
                finally:
                    sem.release()
            threading.Thread(target=_worker, daemon=True).start()

    def greet(self, conn):
        try:
            handshake(conn, self.authkey, server=True)
        except Exception as e:
            self.log(f"pipe handshake failed: {e.__class__.__name__}")
            conn.close()
            return
        self.serve(conn)

    def serve(self, conn):
        try:
            if not conn.poll(10.0):
                return
            req = json.loads(conn.recv_bytes(1 << 22)[1:])
            if not isinstance(req, dict):
                return
            if req.get("op") == "ping":
                send_json(conn, {"ok": True, "instance": self.instance, "pid": os.getpid(), "world": self.world})
            elif req.get("op") == "run":
                self.serve_run(conn, req)
            elif req.get("op") == "adopt":
                self.serve_adopt(conn, req)
            elif req.get("op") == "whereis":
                send_json(conn, self.whereis(int(req.get("pid") or 0)))
        except (EOFError, OSError):
            pass
        except Exception:
            self.log("serve failed: " + traceback.format_exc(limit=3).replace("\n", " | "))
        finally:
            conn.close()

    def client_message(self, conn):
        try:
            msg = conn.recv_bytes(65536)
        except (EOFError, OSError):
            raise Cancelled("client disconnected")
        if msg[:1] == b"J":
            try:
                body = json.loads(msg[1:])
            except ValueError:
                return
            if isinstance(body, dict) and body.get("op") == "cancel":
                raise Cancelled("client cancelled")

    def serve_run(self, conn, req):
        provider = safe(req.get("provider"), "other").lower()
        provider = provider if provider in PROVIDERS else "other"
        name = safe(req.get("session"))
        cls = req.get("cls") if req.get("cls") in CLASSES else "normal"
        raw_argv = req.get("argv")
        if not isinstance(raw_argv, list) or not raw_argv:
            return send_json(conn, {"event": "error", "kind": "request", "message": "argv must be a non-empty list"})
        argv = [str(a) for a in raw_argv]
        raw_env = req.get("env")
        if raw_env is not None and not (isinstance(raw_env, dict) and all(isinstance(k, str) and isinstance(v, str)
                                                                           for k, v in raw_env.items())):
            return send_json(conn, {"event": "error", "kind": "request", "message": "env must be a string dict or null"})
        raw_est = req.get("est_gib")
        est_req = None
        if raw_est is not None:
            if isinstance(raw_est, bool):
                return send_json(conn, {"event": "error", "kind": "request", "message": "est_gib must be finite > 0"})
            try:
                v = float(raw_est)
            except (TypeError, ValueError):
                return send_json(conn, {"event": "error", "kind": "request", "message": "est_gib must be a number"})
            if not (math.isfinite(v) and 0 < v <= 1024):
                return send_json(conn, {"event": "error", "kind": "request",
                                        "message": "est_gib must be finite in (0, 1024]"})
            est_req = v
        label, head = describe(argv)
        fingerprint = hashlib.sha1(f"{provider}|{head}".encode()).hexdigest()[:16]
        with self.lock:
            try:
                s = self.session(provider, name, cls)
            except wj.JobTaken as e:
                return send_json(conn, {"event": "error", "kind": "session",
                                        "message": f"Guardian refused session {provider}/{name}: {taken_reason(e)}"})
            est, src, _ = P.estimate(self.ledger.profile(fingerprint), est_req, self.cfg)
            run = Run(uuid.uuid4().hex[:12], s, argv, req.get("cwd"), raw_env, bool(req.get("console")),
                      est, src, src == "exploration", label, fingerprint)
            run.est_s, run.est_s_source = P.estimate_seconds(self.ledger.durations(fingerprint), self.cfg)
            self.ledger.run_requested({"run_id": run.run_id, "provider": provider, "session": name, "cls": s.cls,
                                       "fingerprint": fingerprint, "cwd": run.cwd, "label": label, "est_gib": est,
                                       "est_source": src, "unprofiled": run.unprofiled, "t_request": time.time()})
            # Revoke the probe's idle lease before admission, even for a short job.
            lease = getattr(self, "_probe_lease", None)
            if lease is not None:
                try:
                    lease[:] = bytes(8)
                except (OSError, ValueError):
                    pass  # Never block admission on optional probe feedback.
            self.live[run.run_id] = run
            s.live_runs += 1
            s.t_last = time.time()
            self.queue.append(run)
            self.admit_once(time.monotonic())
        send = lambda obj: send_json(conn, obj, run.send_lock)
        rc, state = None, "failed"
        try:
            send({"event": "accepted", "run_id": run.run_id, "est_gib": round(est, 2), "est_source": src})
            told = None
            while not run.admitted.wait(0.25):
                if run.cancelled:
                    raise Cancelled(run.cancelled)
                if run.reason and run.reason != told:
                    told = run.reason
                    send({"event": "queued", "reason": run.reason, "numbers": run.numbers})
                if conn.poll(0):
                    self.client_message(conn)
            if run.cancelled:
                raise Cancelled(run.cancelled)
            if conn.poll(0):
                self.client_message(conn)
            self.launch(run)
            send({"event": "started", "run_id": run.run_id, "pid": run.proc.pid, "coverage": run.coverage})
            pumps = []
            if not run.console:
                for stream, tag in ((run.proc.stdout, b"O"), (run.proc.stderr, b"E")):
                    t = threading.Thread(target=self.pump, args=(conn, run, stream, tag), daemon=True)
                    t.start()
                    pumps.append(t)
            while (rc := run.proc.poll()) is None:
                if run.cancelled:
                    raise Cancelled(run.cancelled)
                if conn.poll(0.2):
                    self.client_message(conn)
            for t in pumps:
                t.join(2.0)
            if run.cancelled:
                raise Cancelled(run.cancelled)
            state = "done"
            send({"event": "exit", "code": rc})
        except Cancelled as e:
            state = "cancelled"
            run.cancelled = run.cancelled or str(e)
            self.cancel(run, str(e))
            try:
                send({"event": "exit", "code": 1, "cancelled": run.cancelled})
            except OSError:
                pass
        except SpawnError as e:
            state = "failed"
            run.reason = str(e)
            try:
                send({"event": "error", "kind": e.kind, "message": str(e)})
            except OSError:
                pass
        except (EOFError, OSError):
            state = "cancelled"
            self.cancel(run, "client disconnected")
        except Exception as e:
            state = "failed"
            run.reason = str(e)
            self.cancel(run, f"unexpected error: {e}")
        finally:
            self.finish(run, state, rc)

    def pump(self, conn, run, stream, tag):
        try:
            while True:
                b = stream.read1(65536)
                if not b:
                    return
                with run.send_lock:
                    conn.send_bytes(tag + b)
        except (OSError, ValueError):
            return

    def launch(self, run):
        s = run.session
        run.job = wj.Job.create()
        run.outside = s.cls == "exempt"
        chain = [run.job] if run.outside else [self.root, self.providers[s.provider]["job"], s.job, run.job]
        kw = {"cwd": run.cwd or None, "env": run.env or None}
        if run.console:
            kw["creationflags"] = CREATE_NEW_CONSOLE
        else:
            kw.update(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      creationflags=CREATE_NO_WINDOW)
        self.ledger.run_update(run.run_id, state="starting")
        try:
            run.proc = wj.spawn_in_jobs(run.argv, chain, **kw)
        except wj.WinError as e:
            raise SpawnError("assign", f"job assignment failed: {e}")
        except OSError as e:
            raise SpawnError("spawn", f"cannot start {os.path.basename(run.argv[0])}: {e}")
        pid = run.proc.pid
        with self.lock:
            run.t_start, run.state = time.monotonic(), "running"
            if run.outside and (s.paused or self.providers[s.provider]["paused"]):
                err = self.hold_outside(s, True)
                self.log(f"run {run.run_id} ({s.key}) starts paused, outside the pool"
                         + (f" [error {err}]" if err else ""))
        in_root, in_session = wj.in_job(pid, self.root.h), wj.in_job(pid, s.job.h)
        prio = wj.priority_class(pid)
        if run.outside:
            run.coverage = ("exempt, outside the pool" if not in_root else "partial") + f", priority {prio}"
        else:
            run.coverage = ("enforced" if in_root and in_session else "partial") + f", priority {prio}"
        self.ledger.run_update(run.run_id, state="running", t_start=time.time(), pid=pid, coverage=run.coverage)

    def cancel(self, run, why):
        with self.lock:
            if run in self.queue:
                self.queue.remove(run)
            run.admitted.set()
        if run.job and run.state == "running":
            try:
                run.job.terminate(1)
            except OSError as e:
                self.log(f"terminate {run.run_id} failed: {e}")
        self.log(f"cancelled run {run.run_id} ({run.session.key}): {why}")

    def finish(self, run, state, rc):
        cpu_s = peak = None
        lingering = False
        if run.job:
            try:
                acc, lim = run.job.accounting(), run.job.limits()
                cpu_s, peak = acc["cpu_s"], lim["peak_job_mem_bytes"]
                lingering = acc["active"] > 0
            except OSError:
                lingering = False
        with self.lock:
            if run in self.queue:
                self.queue.remove(run)
            self.live.pop(run.run_id, None)
            run.session.live_runs = max(0, run.session.live_runs - 1)
            if run.outside and cpu_s:
                run.session.outside_done_s += cpu_s
            run.state = state
            if run.job:
                if lingering and state != "cancelled":
                    self.lingering.append(run)
                else:
                    run.job.close()
            if self.queue and not self.stop.is_set() and self.sample is not None:
                self.admit_once(time.monotonic())
        self.ledger.run_update(run.run_id, state=state, t_end=time.time(), exit_code=rc, cpu_s=cpu_s,
                               peak_commit_bytes=peak, reason=run.cancelled or run.reason or "")

    def serve_adopt(self, conn, req):
        provider = safe(req.get("provider"), "other").lower()
        provider = provider if provider in PROVIDERS else "other"
        cls = req.get("cls") if req.get("cls") in CLASSES else "normal"
        try:
            pid = int(req["pid"])
        except (KeyError, TypeError, ValueError):
            return send_json(conn, {"ok": False, "state": "refused", "reason": "no pid given"})
        skip = {int(x) for x in (req.get("skip") or [])[:64] if str(x).isdigit()}
        send_json(conn, self.adopt(pid, provider, safe(req.get("session")), cls, safe(req.get("via"), "hook"), skip))

    # ---- dashboard API ---------------------------------------------------------------------------------------
    def state(self):
        with self.lock:
            s = self.sample
            c, m = self.cfg["cpu"], self.cfg["memory"]
            active_mr = self._is_active_mr()
            cap_pct = self.active_pool_cap_percent() if self.control else self.effective_cap()
            cap_cores_eff = self.active_pool_cap_cores() if self.control else round(self.effective_cap() / 100 * self.world, 2)
            budget = round(float(self.world) if cap_cores_eff is None else cap_cores_eff, 2)
            level, kind = self.experience(time.monotonic())
            prov_cores = collections.Counter()
            for x in self.sessions.values():
                prov_cores[x.provider] += x.usage
            line, fall = m["commit_reserve_engage_gib"], getattr(s, "commit_fall_gib_per_min", None)
            at, quiet = self.cap.fall_alarm_at, self.cap.fall_quiet_since
            desk = [x for x in self.sessions.values() if x.desktop and not x.nested]
            mr_caps = getattr(self, "_mr_session_caps", {}) if active_mr else None
            state = {
                "t": time.time(), "instance": self.instance, "world_cpus": self.world, "ncpu": wj.NCPU,
                "mode": self.cap.mode if self.control else "ROLLED_BACK", "control": self.control,
                "policy_version": self._active_policy_version(),
                "cap": cap_pct, "cap_cores": budget, "cap_min": c["minimum_cap_percent"],
                "night": ({"active": self.quiet.active, "limit": self.quiet.limit, "base": self.cap.cap,
                           "reason": self.quiet.reason, "pressure": self.quiet.pressure,
                           "sensors": self.quiet.status(time.time())} if getattr(self, "quiet", None) else None),
                "cap_max": c["maximum_cap_percent"], "pool_cores": round(self.pool_cores, 2),
                "cpu_busy": s.cpu_busy if s else None,
                "available_gib": round(s.available_gib, 1) if s and s.available_gib is not None else None,
                "commit_headroom_gib": round(s.commit_headroom_gib, 1) if s and s.commit_headroom_gib is not None else None,
                "commit_fall": {"gib_per_min": None if fall is None else round(fall, 2),
                                "alarm": None if at is None else "firing" if s and at == s.t else "held",
                                "fired_s_ago": round(s.t - at) if s and at is not None else None,
                                "quiet_s": round(s.t - quiet) if s and at is not None and quiet is not None
                                else None},
                "admission": {"open": self.cap.admission_open, "reason": self.cap.admission_reason, "hold": self.hold},
                "pool_priority": self.pool_priority_readback, "allocator": self.allocator_on,
                "agent_priority": {"io": self.agent_io if self.control else "normal",
                                   "memory": self.agent_memory if self.control else "normal",
                                   "io_configured": self.agent_io, "memory_configured": self.agent_memory,
                                   "set": sum(1 for v in self.niced.values() if v),
                                   "refused": sum(1 for v in self.niced.values() if not v)},
                "desktop": self.desktop_on,
                "bg_app_demote": (self._bg_demoter.status() if getattr(self, "_bg_demoter", None) is not None else None),
                "fg_events": {
                    **(self._fg_watcher.status() if getattr(self, "_fg_watcher", None) is not None
                       else {"mode": "poll_fallback", "events_total": 0, "dedup_dropped": 0,
                             "last_event_age_s": None, "last_exe": None, "error": None}),
                    **dict(getattr(self, "_fg_event_stats", None) or {}),
                },
                "desktop_process_limit": {
                    "limit": self.cfg["safety"]["desktop_process_limit"] if self.control else None,
                    "configured": self.cfg["safety"]["desktop_process_limit"],
                    "jobs": sum(1 for x in desk if (x.limits or {}).get("processes")), "desktop_jobs": len(desk)},
                "census": self.census,
                "memory": {"agents_gib": round(self.agents_gib, 2), "budget_gib": m["agent_memory_budget_gib"],
                           "rung": self.mem.rung, "pressure": self.mem.since is not None, "trim": m["pressure_trim"],
                           "pause": m["pressure_pause"],
                           "hard_limit_gib": m["job_commit_hard_limit_gib"] if self.control else None,
                           "hard_limit_configured_gib": m["job_commit_hard_limit_gib"],
                           "reserve_gib": m["commit_reserve_gib"] if self.control else None,
                           "reserve_configured_gib": m["commit_reserve_gib"],
                           "spare_gib": round(self.reserve_spare, 2) if self.reserve_spare is not None else None,
                           "reserve_engaged": self.reserve_engaged, "reserve_engage_gib": line,
                           "reserve_lift_gib": None if line is None else line + P.RESERVE_LIFT_GIB,
                           "session_floor_gib": m["session_commit_floor_gib"],
                           "pending_lifts": [e[0] for e in self.pending_lifts],
                           "reserve_clamped": sorted(self.reserve_clamped),
                           "job_limits": {k: {"commit_gib": None if self.reserve_commits.get(k) is None
                                              else round(self.reserve_commits[k], 2),
                                              "limit_gib": round(w, 2) if w else None}
                                          for k, _, _, w, _ in self.reserve_jobs()},
                           "paused": sorted(self.mem_paused),
                           "trimmed_gib": round(self.trimmed_gib, 2)},
                "experience": {"level": level, "kind": kind, "probe": self.probe_last,
                               "inject_left_s": round(self.inject[0] - time.monotonic())
                               if self.inject and self.inject[0] > time.monotonic() else 0},
                "notes": self.cap.notes,
                "disk": {"reader": "open" if self.disk_reader else "not open",
                         "error": getattr(self.disk_reader, "error", None),
                         "disk": (self.disk_worst or (None,))[0], "window": (self.disk_worst or (None, None))[1],
                         "modified_gib": (self.disk_reading or {}).get("modified_gib"),
                         "level": (self.disk_worst or (None, None, None))[2], "experience": self.disk_level,
                         "share": None if self.disk_share is None else round(self.disk_share, 3),
                         "share_line": self.cfg["disk"]["backoff_min_agent_share"],
                         "steps": P.disk_steps(self.cfg), "rung": self.disk.rung, "target": self.disk.target,
                         "notes": self.disk.notes, "rate_capped": self.disk_capped,
                         "rate_cap_refused": sorted(self.disk_cap_failed), "paused": sorted(self.disk_paused),
                         "very_low_processes": len(self.io_override)},
                "providers": [{"name": n, "paused": p["paused"], "cores": round(prov_cores[n], 2)}
                              for n, p in self.providers.items()],
                "sessions": [{"key": k, "provider": x.provider, "name": x.name, "cls": x.cls,
                              "allocation_weight": c["allocation_weights"].get(x.cls, 5), "paused": x.paused,
                              "provider_paused": self.providers[x.provider]["paused"], "usage": round(x.usage, 2),
                              "cap_cores": mr_caps.get(k) if active_mr else self.alloc.caps.get(k), "runs": x.live_runs,
                              "desktop": x.desktop and not x.nested, "nested": x.nested,
                              "memory_paused": k in self.mem_paused, "disk_paused": k in self.disk_paused,
                              "exempt_left_s": max(0, round(x.exempt_until - time.time()))
                              if x.cls == "exempt" else None}
                             for k, x in self.sessions.items()],
                "queue_order": "mr_aged_srpt" if self._use_mr_queue_dispatch() else self.cfg["queue"]["order"],
                "queue": [{"run_id": r.run_id, "session": r.session.key, "label": r.label, "reason": r.reason,
                           "est_gib": round(r.est_gib, 2), "numbers": r.numbers,
                           "est_s": round(r.est_s) if r.est_s is not None else None, "est_s_source": r.est_s_source,
                           "waiting_s": round(time.monotonic() - r.t_request)}
                          for r in [x["run"] for x in (
                              mr_queue_order(
                                  [{"run": r, "cls": r.session.cls, "t_request": r.t_request, "est_s": r.est_s,
                                    "share": r.session.cpu_s / c["allocation_weights"].get(r.session.cls, 5)}
                                   for r in self.queue],
                                  time.monotonic(), getattr(self, "_mr_queue_admit_idx", 0),
                                  aging_tau_s=self._mr_queue_params()[0],
                                  max_wait_s=self._mr_queue_params()[1],
                                  srpt_ratio=self._mr_queue_params()[2],
                              ) if self._use_mr_queue_dispatch() else P.queue_order(
                                  [{"run": r, "cls": r.session.cls, "t_request": r.t_request, "est_s": r.est_s,
                                    "share": r.session.cpu_s / c["allocation_weights"].get(r.session.cls, 5)}
                                   for r in self.queue], self.cfg["queue"]["order"], time.monotonic()))]],
                "runs": [{"run_id": r.run_id, "session": r.session.key, "label": r.label, "state": r.state,
                          "pid": r.proc.pid if r.proc else getattr(r, "pid", None), "coverage": r.coverage,
                          "est_gib": round(r.est_gib, 2), "est_source": r.est_source,
                          "commit_gib": round(r.commit_gib, 2)} for r in self.live.values() if r.state != "queued"],
                "apps": self.apps_rows, "outside": self.outside,
                "events": list(self.events)[:30], "history": list(self.history)[-180:],
                "policy_engine": getattr(self, "policy_engine", "policy7"),
                "shadow_mode": bool(getattr(self, "shadow_mode", False)),
                "abs_mode": getattr(self, "abs_mode", "off") if getattr(self, "_mr_ctrl", None) else "off",
                "mem_probe_mib": int(getattr(self, "mem_probe_mib", 0) or 0),
            }
            mr_ctrl = getattr(self, "_mr_ctrl", None)
            if mr_ctrl is not None:
                mr_dec = getattr(self, "_mr_last_dec", None)
                abs_act = getattr(self, "_abs_act", None)
                tr = getattr(self, "_mr_translator", None)
                h1_stats = dict(getattr(self, "_mr_h1_stats", None)
                                or {"attempts": 0, "applied": 0, "clamped": 0, "active_pids": 0})
                h1_stats["active_pids"] = len(getattr(self, "_mr_h1_demoted", ()))
                state["mr_headway"] = {
                    "version": mr_dec.controller if mr_dec is not None else MR_VERSION,
                    "scores": mr_dec.scores if mr_dec is not None else None,
                    "limits": mr_dec.limits if mr_dec is not None else None,
                    "pool_cap_cores": getattr(self, "_mr_pool_cap_cores", None),
                    "voice_active": (time.monotonic() < getattr(self, "_voice_active_until", 0.0)),
                    "io_rate_supported": (tr.is_io_rate_supported() if tr is not None
                                          else bool(getattr(self, "_mr_io_supported", True))),
                    "abs_stats": abs_act.stats() if abs_act is not None else None,
                    "h1_stats": h1_stats,
                }
            tracker = getattr(self, "disk_tracker", None)
            episode = tracker.episode if tracker else None
            state["disk_episode"] = episode
            if self.control and getattr(self, "disk_attribution", None):
                state["disk"]["attribution"] = self.disk_attribution
            state = disk_episode.display(state, episode)
            state["backpressure"] = self.backpressure(daemon_state=state).to_dict()
        # Read SQLite outside self.lock so ledger compaction never stalls real-time loops.
        state["recent_runs"] = self.ledger.recent_runs(12)
        state["decisions"] = self.ledger.recent_decisions(25)
        return state

    def action(self, path, b):
        with self.lock:
            now = time.monotonic()
            err = None
            if path == "/api/session":
                s = self.sessions[b["key"]]
                if b.get("cls") == "exempt":
                    minutes = float(self.cfg["queue"]["exempt_minutes"] if b.get("minutes") is None else b["minutes"])
                    if not 0 < minutes <= 24 * 60:
                        raise ValueError("an exemption lasts more than 0 and at most 1440 minutes")
                    self.set_exempt(s, minutes, "set by Stan")
                elif b.get("cls") in CLASSES and b["cls"] != s.cls:
                    self.decide("session_class", s.key, s.cls, b["cls"], b["cls"], None, "set by Stan" +
                                ("; exemption ended early" if s.cls == "exempt" else ""))
                    s.cls, s.exempt_until = b["cls"], None
                if "paused" in b and bool(b["paused"]) != s.paused:
                    s.paused = bool(b["paused"])
                    self.decide("session_pause" if s.paused else "session_resume", s.key, reason=
                                "Stan paused the session: CPU rate 1/10000, processes stay alive" if s.paused
                                else "resumed")
                    if s.paused:
                        self.end_memory_pause(s.key, "Stan paused the session, and that pause holds it now")
                if self.control:
                    if self._is_active_mr():
                        self._mr_reapply_now()
                    else:
                        self.allocate()
            elif path == "/api/provider":
                pname = safe(b["name"]).lower()
                if pname not in PROVIDERS:
                    raise ValueError(f"provider must be one of {', '.join(PROVIDERS)}")
                err = self.set_provider_paused(pname, bool(b["paused"]))
            elif path == "/api/cap":
                c = self.cfg["cpu"]
                v = max(c["minimum_cap_percent"], min(c["maximum_cap_percent"], float(b["cap"])))
                self.cap = replace(self.cap, cap=v, healthy_since=None)
                if self.quiet and self.quiet.active:
                    self.quiet.manual = v
                if self.control:
                    if self._is_active_mr():
                        target_cores = round(v / 100.0 * self.world, 2)
                        self._mr_pool_cap_cores = target_cores
                        self.decide("manual_cap", "AllAgents", requested=target_cores,
                                    reason=f"set by Stan to {v:.0f}%", policy_version=MR_VERSION)
                        self._mr_reapply_now()
                    else:
                        err = self.apply_cap("manual_cap", f"set by Stan to {v:.0f}%")
                        if self.quiet and self.quiet.active:
                            self.allocate()
            elif path == "/api/world":
                self.set_world(b["cpus"], "set by Stan")
            elif path == "/api/queue_order":
                if b.get("order") not in P.QUEUE_ORDERS:
                    raise ValueError(f"order must be one of {', '.join(P.QUEUE_ORDERS)}")
                self.decide("queue_order", "queue", self.cfg["queue"]["order"], b["order"], b["order"],
                            reason="set by Stan")
                self.cfg["queue"]["order"] = b["order"]
            elif path == "/api/memory":
                err = self.set_memory(b)
            elif path == "/api/hold":
                self.hold = bool(b["on"])
                self.decide("admission_hold", "queue", requested=self.hold, reason="set by Stan")
            elif path == "/api/inject":
                secs = max(0, min(300, int(b.get("seconds", 30))))
                level = b.get("level", "degraded") if b.get("level") in ("ok", "degraded", "severe") else "degraded"
                self.inject = (now + secs, level) if secs else None
                self.decide("inject", "experience", requested={"level": level, "seconds": secs},
                            reason="test sample injected by Stan (acceptance: fast back-off, slow recovery)")
            elif path == "/api/pool_priority":
                if b.get("priority") not in ("below_normal", "normal"):
                    raise ValueError("priority must be below_normal or normal")
                if self.control:
                    err = self.set_pool_priority(b["priority"], "set by Stan")
                else:
                    self.pool_priority = b["priority"]
            elif path == "/api/allocator":
                self.allocator_on = bool(b["on"])
                self.decide("allocator", "sessions", requested=self.allocator_on,
                            reason="per-session caps on" if self.allocator_on else "off: kernel per-thread sharing")
                if self.control and not self._is_active_mr():
                    self.allocate()
            elif path == "/api/desktop":
                self.set_desktop(bool(b["on"]), "set by Stan")
            elif path == "/api/agent_priority":
                self.set_agent_priority(b.get("io"), b.get("memory"))
            elif path == "/api/cancel":
                run = self.live[b["run_id"]]
                if isinstance(run, Adopted):
                    raise ValueError("an adopted CLI is not cancelled from here; close it where it runs")
                run.cancelled = "cancelled by Stan from the dashboard"
                if run in self.queue:
                    self.queue.remove(run)
                run.admitted.set()
            elif path == "/api/adopt":
                pid, provider = int(b["pid"]), safe(b.get("provider"), "other").lower()
                provider = provider if provider in PROVIDERS else "other"
                return self.adopt(pid, provider, safe(b.get("session"), f"{provider}-{pid}"),
                                  b.get("cls") if b.get("cls") in CLASSES else "normal", "guardctl")
            elif path == "/api/media":
                level = P.media_window_level(b, self.cfg["observation"])
                self.media = {"t": now, "level": level, "raw": b}
            elif path == "/api/rollback":
                errs = self.rollback("requested by Stan")
                if errs:
                    return {"ok": False, "error": "; ".join(errs)}
            elif path == "/api/resume_control":
                self.control = True
                self.pending_lifts = tuple(e for e in self.pending_lifts if e[3])
                self.set_pool_priority(self.pool_priority, "control resumed")
                for s in [x for x in self.sessions.values() if x.desktop and not x.nested]:
                    self.desktop_limits(s, True)
                if self._is_active_mr():
                    self._mr_reapply_now()
                else:
                    err = self.apply_cap("resume_control", "control resumed")
                if self.cfg["memory"]["job_commit_hard_limit_gib"]:
                    self.set_hard_limit(self.cfg["memory"]["job_commit_hard_limit_gib"], "control resumed")
                self.apply_reserve(getattr(self.sample, "commit_headroom_gib", None))
            elif path == "/api/shutdown":
                threading.Thread(target=self.shutdown, daemon=True).start()
            else:
                raise KeyError(path)
        if err:
            return {"ok": False, "error": err}
        return {"ok": True}

    def set_memory(self, b):
        m = self.cfg["memory"]
        keys = {"budget_gib": "agent_memory_budget_gib", "trim": "pressure_trim", "pause": "pressure_pause",
                "hard_limit_gib": "job_commit_hard_limit_gib", "reserve_gib": "commit_reserve_gib",
                "reserve_engage_gib": "commit_reserve_engage_gib", "session_floor_gib": "session_commit_floor_gib"}
        before = {k: m[v] for k, v in keys.items()}
        for k in ("budget_gib", "hard_limit_gib"):
            if k in b and b[k] is not None and not 0 < float(b[k]) <= 1024:
                raise ValueError(f"{k} must be more than 0 and at most 1024 GiB, or null for none")
        P.check_over({"memory": {keys[k]: b[k] for k in ("reserve_gib", "reserve_engage_gib", "session_floor_gib")
                                  if k in b}})
        err = None
        if "hard_limit_gib" in b and self.control:
            want = None if b["hard_limit_gib"] is None else float(b["hard_limit_gib"])
            err = self.set_hard_limit(want, "set by Stan")
            if err:
                return err
        for k, v in keys.items():
            if k in b:
                m[v] = (bool(b[k]) if k in ("trim", "pause") else None if b[k] is None else float(b[k]))
        self.decide("memory_settings", "agent memory", before, {k: m[v] for k, v in keys.items()}, reason="set by Stan")
        if "hard_limit_gib" in b and self.control:
            self.apply_reserve(getattr(self.sample, "commit_headroom_gib", None))
        return None


class ExclusiveHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False
    request_queue_size = 32

    def __init__(self, *args, **kwargs):
        self._worker_sem = threading.BoundedSemaphore(MAX_HTTP_WORKERS)
        super().__init__(*args, **kwargs)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, client_address):
        if not self._worker_sem.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        t = threading.Thread(target=self._run_request, args=(request, client_address), daemon=True)
        t.start()

    def _run_request(self, request, client_address):
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._worker_sem.release()


def make_handler(g):
    class Api(BaseHTTPRequestHandler):
        server_version = "Guardian/1"
        timeout = 10.0

        def log_message(self, *args):
            pass

        def _cookie_value(self):
            raw = self.headers.get("Cookie")
            if not raw:
                return ""
            try:
                jar = SimpleCookie()
                jar.load(raw)
                m = jar.get("guardian_session")
                return m.value if m else ""
            except Exception:
                return ""

        def _send(self, code, body, ctype="application/json", extra_headers=None):
            data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _allowed(self):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            return host in ("127.0.0.1", "localhost")

        def _token_ok(self, candidate):
            return bool(g.token) and bool(candidate) and secrets.compare_digest(candidate, g.token)

        def _cookie_ok(self):
            sc = getattr(g, "session_cookie", "")
            val = self._cookie_value()
            return bool(sc) and bool(val) and secrets.compare_digest(val, sc)

        def _authed(self, *, is_post=False):
            if self._token_ok(self.headers.get("X-Guardian-Token", "")):
                return True
            if self._cookie_ok():
                if not is_post or self.headers.get("X-Guardian-Requested-With") == "1":
                    return True
            return False

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if not self._allowed():
                return self._send(403, {"error": "host"})
            if path == "/":
                qs = parse_qs(query) if query else {}
                tok = (qs.get("token") or [""])[0]
                if tok:
                    if self._token_ok(tok):
                        cookie = f"guardian_session={g.session_cookie}; HttpOnly; SameSite=Strict; Path=/"
                        self.send_response(303)
                        self.send_header("Location", "/")
                        self.send_header("Set-Cookie", cookie)
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    return self._send(401, {"error": "token"})
                # Never embed the bearer secret in unauthenticated HTML.
                html = DASHBOARD.read_text(encoding="utf-8").replace("__GUARDIAN_TOKEN__", "")
                return self._send(200, html.encode(), "text/html; charset=utf-8")
            if not self._authed(is_post=False):
                return self._send(401, {"error": "token"})
            if path == "/api/state":
                return self._send(200, g.state())
            if path == "/api/backpressure":
                qs = parse_qs(query) if query else {}
                rclass = (qs.get("rclass") or [None])[0] or None
                mw_raw = (qs.get("max_workers") or [None])[0]
                try:
                    max_workers = max(1, int(mw_raw)) if mw_raw is not None else 6
                except ValueError:
                    max_workers = 6
                st = g.state()
                sig = g.backpressure(daemon_state=st, rclass=rclass, max_workers=max_workers)
                return self._send(200, sig.to_dict(include_meta=True))
            if path == "/api/overview":
                from guardian.overview import overview
                return self._send(200, overview(g.home))
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            path = self.path.split("?")[0]
            if not self._allowed():
                return self._send(403, {"error": "forbidden"})
            try:
                raw_len = self.headers.get("Content-Length") or "0"
                n = int(raw_len)
            except (TypeError, ValueError):
                return self._send(400, {"error": "invalid Content-Length"})
            if n < 0:
                return self._send(400, {"error": "negative Content-Length"})
            if n > 65536:
                return self._send(413, {"error": "too large"})
            try:
                raw = self.rfile.read(n) if n > 0 else b"{}"
                body = json.loads(raw or b"{}", parse_constant=_reject_non_finite)
                if not isinstance(body, dict):
                    return self._send(400, {"error": "JSON body must be an object"})
            except (ValueError, TypeError) as e:
                return self._send(400, {"error": str(e)})
            if path == "/api/login":
                cand = self.headers.get("X-Guardian-Token", "") or str(body.get("token") or "")
                if not self._token_ok(cand):
                    return self._send(401, {"error": "token"})
                cookie = f"guardian_session={g.session_cookie}; HttpOnly; SameSite=Strict; Path=/"
                return self._send(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])
            if not self._authed(is_post=True):
                return self._send(403, {"error": "forbidden"})
            try:
                res = g.action(path, body)
                code = 500 if (isinstance(res, dict) and res.get("ok") is False
                               and "error" in res and "state" not in res) else 200
                return self._send(code, res)
            except KeyError as e:
                return self._send(404, {"error": f"unknown {e}"})
            except (ValueError, TypeError) as e:
                return self._send(400, {"error": str(e)})
            except OSError as e:
                return self._send(500, {"error": str(e)})
    return Api
