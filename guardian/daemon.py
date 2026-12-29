"""Guardian daemon: thin coordinator assembling ControlMixin, MRMixin, DesktopMixin, and ServerMixin.

See guardian/daemon_state.py, guardian/daemon_control.py, guardian/daemon_mr.py,
guardian/daemon_desktop.py, and guardian/daemon_server.py for the cohesive deep modules (each <= 1,500 lines).
"""
import argparse
import collections
import hashlib
import itertools
import json
import math
import mmap
import struct
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import uuid
from dataclasses import replace
from pathlib import Path

from . import backpressure_protocol as BP
from . import deadman as DM
from .bg_app_demote import BackgroundAppDemoter
from .fg_events import SHELL_UI_IMAGES, ForegroundEventWatcher
from . import disk_episode
from . import exempt_protection as EP
from . import policy as P
from . import providers as PV
from . import sensors
from . import storage_attribution
from . import winjob as wj
from .client import CLASSES, handshake, home_dir, pipe_name, ping, send_json
from .daemon_control import ControlMixin
from .daemon_desktop import DesktopMixin
from .daemon_mr import MRMixin
from .daemon_server import DASHBOARD, ExclusiveHTTPServer, ServerMixin, make_handler
from .daemon_state import (
    CREATE_NEW_CONSOLE,
    CREATE_NO_WINDOW,
    DISK_FREE_EVERY,
    DISK_FREE_KEEP,
    DISK_PEAK_BUSY,
    DISK_RECORD_BUSY,
    DISK_RECORD_MS,
    FALL_RECORD_GIB_PER_MIN,
    IDLE_SESSION_TTL_S,
    IO_NOW_SECONDS,
    MAX_SESSIONS,
    PROVIDERS,
    Adopted,
    Cancelled,
    ControlMode,
    GiB,
    MiB,
    PidOverrideRegistry,
    Run,
    Session,
    SpawnError,
    StartRefused,
    _desktop_fast_hosts,
    _interactive_exempt_reason,
    _safe_cmdline,
    _set_process_priority,
    atomic_write_text,
    describe,
    desktop_sweep,
    physical_peak,
    process_birth,
    safe,
    secret,
    sweep_targets,
    taken_reason,
)
from .ledger import Ledger
from .quiet import Quiet

REPO = Path(__file__).resolve().parents[1]
PROBE = Path(__file__).with_name("probe.py")
CONHOST = r"C:\Windows\System32\conhost.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WMI_CREATE = ("$ErrorActionPreference = 'Stop'; $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
              "-Arguments @{CommandLine = $env:GUARDIAN_RELAUNCH_COMMAND; "
              "CurrentDirectory = $env:GUARDIAN_RELAUNCH_CWD}; \"$($r.ReturnValue) $($r.ProcessId)\"")

__all__ = [
    "REPO", "DASHBOARD", "PROBE", "PROVIDERS", "CREATE_NO_WINDOW", "CREATE_NEW_CONSOLE",
    "GiB", "MiB", "FALL_RECORD_GIB_PER_MIN", "DISK_RECORD_BUSY", "DISK_RECORD_MS", "DISK_PEAK_BUSY",
    "IO_NOW_SECONDS", "DISK_FREE_EVERY", "DISK_FREE_KEEP", "IDLE_SESSION_TTL_S", "MAX_SESSIONS",
    "ControlMode", "PidOverrideRegistry", "Session", "Run", "Adopted", "Cancelled", "SpawnError",
    "StartRefused", "Guardian", "ExclusiveHTTPServer", "make_handler",
    "atomic_write_text", "secret", "safe", "describe", "taken_reason", "physical_peak",
    "process_birth", "sweep_targets", "desktop_sweep", "_desktop_fast_hosts",
    "_interactive_exempt_reason", "_safe_cmdline", "_set_process_priority",
    "stdout_path", "relaunch_command", "relaunch_outside_job", "leave_job", "exited_within",
    "open_log", "main",
]


def load_startup_config(home):
    """Read optional <home>/startup.json so restarts preserve engine, ABS mode, probe size, and desktop setting."""
    path = Path(home) / "startup.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    if data.get("policy_engine") in ("policy7", "mr_headway"):
        out["policy_engine"] = data["policy_engine"]
    if data.get("abs_mode") in ("off", "io", "full"):
        out["abs_mode"] = data["abs_mode"]
    if isinstance(data.get("mem_probe_mib"), int) and not isinstance(data.get("mem_probe_mib"), bool):
        out["mem_probe_mib"] = max(0, data["mem_probe_mib"])
    if isinstance(data.get("desktop"), bool):
        out["desktop"] = data["desktop"]
    return out


class Guardian(ControlMixin, MRMixin, DesktopMixin, ServerMixin):
    quiet = None
    outside_fresh = gpu_fresh = census_fresh = False
    gpu = census = app_obs = None
    commit_readings = ()
    reserve_clamped = reserve_failed = frozenset()
    reserve_spare = root_mem_gib = None
    reserve_commits = {}
    reserve_engaged = False
    reserve_broken = False
    pending_lifts = ()
    disk = P.DiskState()
    disk_reader = disk_reading = disk_worst = disk_level = disk_share = disk_free = None
    disk_async = False
    disk_latest = None
    disk_stale_seconds = 3.5
    _disk_last_seq = 0
    disk_last_read_s = 0.0
    tick_stall_warn_s = 2.0
    disk_free_tried = -math.inf
    disk_levels = io_agent_rows = io_outside_rows = io_outside_top = io_outside_detail = io_outside_system = ()
    io_session_rows = ()
    io_totals = {}
    io_override = {}
    disk_paused = frozenset()
    disk_cap_failed = frozenset()
    disk_capped = None

    def __init__(self, instance="main", world_cpus=None, initial_cap=None, cfg_over=None, port=8765, probe=True,
                 apps=True, desktop=None, policy_engine="policy7", shadow=False, abs_mode="io", mem_probe_mib=None):
        self.instance, self.port = safe(instance, "main"), port
        self.policy_engine = policy_engine if policy_engine in ("policy7", "mr_headway") else "policy7"
        self.shadow_mode = bool(shadow)
        self.abs_mode = abs_mode if abs_mode in ("off", "io", "full") else "io"
        self.mem_probe_mib = ((256 if self.policy_engine == "mr_headway" else 0)
                              if mem_probe_mib is None else max(0, int(mem_probe_mib)))
        self._mr_ctrl = self._mr_translator = self._abs_act = None
        self._mr_last_dec = self._mr_last_plan = None
        self._mr_last_sanitized = {}
        self._mr_pause_until = {}
        self._mr_paused_keys = set()
        self._mr_fail_streak = 0
        self._mr_ok_streak = 0
        self._mr_fallback_p7 = False
        self._self_cpu_prev = None
        self._mr_io_totals = {}
        self._mr_io_supported = True
        self._mr_abs_base_caps = {}
        self._mr_io_capped = set()
        self._mr_io_prio_pids = {}
        self._mr_fg_prev = None
        self._mr_wake_until = -math.inf
        self._mr_pool_cap_cores = None
        self._mr_cpu_calm_since = None
        self._voice_active_until = 0.0
        self._mr_session_caps = {}
        self._mr_cpu_relax_since = None
        self._mr_h1_demoted = {}
        self._mr_h1_stats = {"attempts": 0, "applied": 0, "clamped": 0, "active_pids": 0}
        self._mr_step_broken = False
        self._abs_applied_state = {}
        self._pid_registry = PidOverrideRegistry()
        self._bg_demoter = BackgroundAppDemoter(grace_s=3.0)
        self._fg_watcher = None
        self._fg_event_wake_until = 0.0
        self._fg_event_stats = {"voice_triggers": 0, "shell_triggers": 0, "restore_triggers": 0, "tick_wakes": 0}
        self._tick_wake = threading.Event()
        self._last_tick_wake = 0.0
        self._mr_queue_admit_idx = 0
        self._desktop_skip_birth = {}
        self._probe_epoch = 0
        self.disk_async = False
        self.disk_latest = None
        self._disk_last_seq = 0
        self.disk_last_read_s = 0.0
        self.tick_stall_warn_s = 2.0
        self.desktop_on = self.instance == "main" if desktop is None else bool(desktop)
        self.desktop_skip = set()
        self.marked_apps = set()
        self.home = home_dir(self.instance)
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = P.merged(P.DEFAULTS, cfg_over)
        self.disk_tracker = disk_episode.Tracker(self.cfg["disk"])
        self.disk_evidence_path = self.home / "disk-episodes.sqlite3"
        self.disk_source = storage_attribution.Sampler()
        self.disk_attribution = None
        if self.cfg["queue"]["order"] not in P.QUEUE_ORDERS:
            raise SystemExit(f"queue order must be one of {', '.join(P.QUEUE_ORDERS)}")
        c = self.cfg["cpu"]
        self.world = max(1, min(wj.NCPU, int(world_cpus or wj.NCPU)))
        self.mask = sum(1 << i for i in range(wj.NCPU - self.world, wj.NCPU)) if self.world < wj.NCPU else None
        self.cap = P.CapState(cap=float(initial_cap or c["initial_cap_percent"]))
        self.quiet = Quiet(self.home, live=True) if self.instance == "main" and os.getenv("LOCALAPPDATA") else None
        self.alloc = P.AllocState()
        self.allocator_on = True
        self.control = True
        self.lock = threading.RLock()
        self.ledger = Ledger(self.home / "guardian.sqlite3", archive_days=self.cfg["ledger"]["archive_days"])
        self.sessions, self.providers, self.queue, self.live, self.lingering = {}, {}, [], {}, []
        self.adopted = {}
        self.hold = False
        self.inject = None
        self.media = None
        self.probe_levels = collections.deque(maxlen=5)
        self.probe_last, self.probe_t, self.probe_proc, self.probe_job = None, 0.0, None, None
        self.probe_enabled, self.apps_enabled = probe, apps
        self.sample = None
        self.history = collections.deque(maxlen=300)
        self.events = collections.deque(maxlen=200)
        self.apps_rows = []
        self.outside = None
        self.last_launch, self.launch_starts = -1e9, []
        self.pool_priority = c["pool_priority"]
        self.pool_priority_readback = None
        self.agent_io = self.cfg["io"]["agent_io_priority"]
        self.agent_memory = self.cfg["memory"]["agent_memory_priority"]
        self.niced = {}
        self.token = secret(self.home / "http-token", 24)
        self.session_cookie = secrets.token_hex(24)
        self.authkey = secret(self.home / "pipe-authkey", 32).encode()
        self.stop = threading.Event()
        self.busy_fn = wj.system_busy()
        self.busy_fn()
        self.last_core_ok = time.monotonic()
        self.pool_cores = 0.0
        self.mem = P.MemState()
        self.agents_gib = 0.0
        self.trimmed = {}
        self.trimmed_gib = 0.0
        self.mem_paused = set()
        self.census_alerts = set()
        if self.policy_engine == "mr_headway":
            from .abs_actuator import ABSActuator, ABSConfig
            from .multires_daemon_adapter import ActuatorTranslator
            from .multires_scheduler import MRConfig, MRHeadwayController
            self._mr_ctrl = MRHeadwayController(config=MRConfig(recover_to_init_when_idle=True),
                                                pool_priority=self.pool_priority)
            self._mr_translator = ActuatorTranslator(io_rate_supported=True)
            if self.abs_mode != "off":
                self._abs_act = ABSActuator(ABSConfig(enable_io_abs=True, enable_mem_abs=(self.abs_mode == "full")))

    # ---- logging and decisions -----------------------------------------------------------------------------
    def log(self, text):
        line = time.strftime("%H:%M:%S ") + text
        self.events.appendleft(line)
        print(line, flush=True)

    def decide(self, kind, target, before=None, requested=None, readback=None, error=None, reason="",
               policy_version=None):
        self.ledger.decision(kind, target, before, requested, readback, error, reason,
                             policy_version or P.POLICY_VERSION)
        self.log(f"{kind} {target}: {reason}" + (f" [error {error}]" if error else ""))

    def jobname(self, *parts):
        return ".".join((self.instance,) + parts)

    # ---- job tree --------------------------------------------------------------------------------------------
    def start_deadman(self):
        """The helper that lifts every cap if this process dies without a shutdown (issue #18)."""
        dm = DM.Deadman(self.home / DM.REPORT, self.log)
        try:
            dm.start()
        except OSError as e:
            self.log(f"starting the dead-man helper failed, so caps would outlive a killed daemon: {e}")
            return
        self.deadman = wj.WATCH = dm

    def _create_root(self, killed):
        """After a killed daemon its helper still holds the names while it lifts the old caps: wait that out."""
        end = time.monotonic() + (DM.LIFT_DEADLINE_S + 1.0 if killed else 0.0)
        while True:
            try:
                return wj.Job.create(self.jobname("AllAgents"))
            except wj.JobTaken:
                if time.monotonic() >= end:
                    raise
                time.sleep(0.1)

    def open_tree(self):
        last = self.ledger.last_lifecycle()
        killed = last is not None and last[1] == "startup"
        try:
            self.root = self._create_root(killed)
        except wj.JobTaken as e:
            why = taken_reason(e)
            self.decide("startup_refused", "AllAgents", readback={"pids": e.pids}, error=str(e), reason=why)
            if isinstance(e, wj.NameUnusable):
                raise StartRefused(f"{why}. End the process that created that object or link, or start with another "
                                   f"--instance")
            fix = (f"{why}. End the process that holds the job open (the old daemon or the script), or start with "
                   f"another --instance")
            dacl = getattr(e, "guardian_dacl", None)
            if isinstance(e, wj.JobLocked) and dacl:
                fix += (". The job carries Guardian's DACL, so an elevated prompt can still open it with full access "
                        "to end its processes")
            elif isinstance(e, wj.JobLocked) and dacl is False:
                fix += ". The job does not carry Guardian's DACL"
            elif isinstance(e, wj.JobLocked):
                fix += (". If the job carries Guardian's DACL, an elevated prompt can still open it with full access "
                        "to end its processes; its DACL could not be read here")
            raise StartRefused(fix)
        if killed:
            rep = DM.last_report(self.home / DM.REPORT)
            rep = rep if rep and rep.get("t", 0) > last[0] else None
            self.decide("unclean_restart", "AllAgents", readback=rep,
                        reason=f"the daemon started at {time.strftime('%m-%d %H:%M:%S', time.localtime(last[0]))} ended "
                               "without a shutdown; " + (f"its helper lifted the limits of {rep['jobs']} jobs" if rep else
                               "nothing lifted its caps, so a session it had capped keeps that cap until it ends"))
        self.set_pool_priority(self.pool_priority, "startup: agent work yields to the foreground (E9)")
        before = self.root.limits()["flags"] & wj.LIMIT_AFFINITY
        wj.set_job_affinity(self.root, self.mask)
        if self.mask or before:
            self.decide("affinity", "AllAgents", requested=hex(self.mask) if self.mask else None,
                        readback=hex(self.root.extended().Basic.Affinity) if self.mask else None,
                        reason=f"world = {self.world} of {wj.NCPU} logical CPUs")
        self.apply_cap("startup", f"initial cap {self.cap.cap:.0f}% of {self.world} CPUs "
                       f"[engine={self.policy_engine}, version={self._active_policy_version()}, "
                       f"abs={self.abs_mode}, mem_probe_mib={self.mem_probe_mib}]")
        self.log(f"engine startup: policy_engine={self.policy_engine} version={self._active_policy_version()} "
                 f"shadow={self.shadow_mode} abs_mode={self.abs_mode} mem_probe_mib={self.mem_probe_mib}")
        if self.cfg["memory"]["job_commit_hard_limit_gib"]:
            self.set_hard_limit(self.cfg["memory"]["job_commit_hard_limit_gib"], "startup: job_commit_hard_limit_gib")
        stale = self.ledger.reconcile_on_start()
        if stale:
            self.log(f"{len(stale)} runs from an earlier daemon marked NEEDS_RECONCILIATION")

    # ---- probe and background observers ----------------------------------------------------------------------
    def start_probe(self):
        cmd = [sys.executable, "-I", str(PROBE)]
        lease = None
        try:
            name = "GuardianProbe-" + secrets.token_hex(16)
            lease = mmap.mmap(-1, 8, tagname=name)
            cmd.append("--adaptive=" + name)
        except OSError:
            pass
        if getattr(self, "mem_probe_mib", 0) > 0:
            cmd += ["--mem-touch-mib", str(self.mem_probe_mib)]
        old_proc, old_job = self.probe_proc, self.probe_job
        if old_job is not None:
            try:
                old_job.close()
            except OSError:
                pass
            self.probe_job = None
        if old_proc is not None and old_proc.stdout is not None:
            try:
                old_proc.stdout.close()
            except OSError:
                pass
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                creationflags=CREATE_NO_WINDOW)
        new_job = None
        try:
            if self.mask:
                new_job = wj.Job.create()
                new_job.assign(proc.pid)
                wj.set_job_affinity(new_job, self.mask)
        except OSError:
            if new_job is not None:
                new_job.close()
            try:
                proc.kill()
                if proc.stdout:
                    proc.stdout.close()
            except OSError:
                pass
            raise
        with self.lock:
            self._probe_epoch = getattr(self, "_probe_epoch", 0) + 1
            epoch = self._probe_epoch
            self._probe_lease = lease
            self.probe_proc = proc
            self.probe_job = new_job
            self.probe_last = None
            self.probe_t = 0.0
            self.probe_levels.clear()
        threading.Thread(target=self.probe_reader, args=(proc, epoch), daemon=True).start()

    def _idle_lease(self, now):
        s = self.sample
        if (s is None or not 0 <= now - s.t < 1.5 or s.age_s > 1.5 or self.queue
                or s.cpu_busy is None or not 0 <= s.cpu_busy < .2
                or s.pool_cores is None or s.pool_cores > .03
                or any(x.live_runs for x in self.sessions.values())
                or len(self.probe_levels) < 5 or any(v != "ok" for v in self.probe_levels)
                or s.experience not in (None, "ok")):
            return 0.0
        return now + 1.3

    def probe_reader(self, proc, epoch=None):
        obs = self.cfg["observation"]
        for line in proc.stdout:
            try:
                w = json.loads(line)
            except ValueError:
                continue
            with self.lock:
                if epoch is not None and epoch != getattr(self, "_probe_epoch", epoch):
                    return
                if self.probe_proc is not proc:
                    return
                self.probe_levels.append(P.probe_window_level(w, obs))
                self.probe_last, self.probe_t = w, time.monotonic()
                lease = getattr(self, "_probe_lease", None)
                if lease is not None:
                    try:
                        lease[:] = struct.pack("<d", self._idle_lease(self.probe_t))
                    except (AttributeError, TypeError, ValueError, OSError):
                        # Old leases expire even if publication fails.
                        pass

    def _load_members(self):
        with self.lock:
            members = self.members() | self.own_pids()
            for r in list(self.live.values()) + self.lingering:
                if getattr(r, "outside", False) and r.job:
                    try:
                        members.update(r.job.pids())
                    except OSError:
                        pass
            return members

    def apps_loop(self):
        from .apps import AppObserver, LoadObserver
        obs, load = AppObserver(), LoadObserver()
        self.app_obs = obs
        use_short = (getattr(type(load), "supports_short_poll", False) is True
                     and callable(getattr(load, "poll_short", None))
                     and callable(getattr(load, "flush", None)))
        while True:
            if use_short:
                if self.stop.is_set():
                    return
                out = None
                try:
                    members = ()
                    last_now = None
                    for _ in range(8):
                        if self.stop.wait(0.25):
                            return
                        members = self._load_members()
                        last_now = time.monotonic()
                        step = load.poll_short(members, now=last_now)
                        if step:
                            for img_low, step_cores in step.items():
                                if img_low in EP.VOICE_DICTATION_IMAGES and step_cores >= 0.15:
                                    with self.lock:
                                        self._voice_active_until = time.monotonic() + 4.0
                                    break
                    out = load.flush(members, now=last_now)
                except Exception as e:
                    out = {"error": str(e)}
            else:
                if self.stop.wait(2.0):
                    return
                try:
                    out = load.sample(self._load_members())
                except Exception as e:
                    out = {"error": str(e)}
            io = out.pop("io", None) if isinstance(out, dict) else None
            with self.lock:
                self.outside, self.outside_fresh = out, True
                if isinstance(out, dict):
                    for item in (out.get("top") or ()):
                        if (isinstance(item, dict)
                                and (item.get("name") or "").lower() in EP.VOICE_DICTATION_IMAGES
                                and float(item.get("cores") or 0.0) >= 0.15):
                            self._voice_active_until = time.monotonic() + 4.0
                            break
                if io is not None:
                    t = time.monotonic()
                    self.io_outside_rows = self.io_outside_rows + [(t, io["bytes"])]
                    self.io_outside_top = self.io_outside_top + [(t, io["top"])]
                    if "detail" in io:
                        self.io_outside_detail = self.io_outside_detail + [(t, io["detail"])]
                        if "system" in io:
                            self.io_outside_system = self.io_outside_system + [(t, io["system"])]
            try:
                rows = obs.sample()
                with self.lock:
                    desk = [(x.app_pids, x.usage) for x in self.sessions.values() if x.desktop]
                    tree = self.pool_cores - sum(u for _, u in desk)
                for r in rows:
                    if r.get("hosts_guardian") and r.get("cores") is not None:
                        r["cores"] = round(max(0.0, r["cores"] - tree), 2)
                        r["coverage"] += "; Guardian pool subtracted (daemon runs inside this app)"
                    mine = [u for pids, u in desk if r.get("root_pid") in pids]
                    if mine and r.get("cores") is not None:
                        r["cores"] = round(max(0.0, r["cores"] - sum(mine)), 2)
                        r["coverage"] += "; desktop jobs subtracted (Guardian counts them in its pool)"
                self.apps_rows = rows
            except Exception as e:
                self.apps_rows = [{"name": "?", "error": str(e)}]
            try:
                self.refresh_disk_free(time.monotonic())
            except Exception as e:
                self.log(f"reading the free disk space failed: {e}")

    def census_loop(self):
        while not self.stop.wait(self.cfg["observation"]["census_interval_seconds"]):
            try:
                table = wj.process_table()
                if table:
                    self.census_once(table)
            except Exception:
                self.log("census failed: " + traceback.format_exc(limit=3).replace("\n", " | "))

    def census_once(self, table):
        o = self.cfg["observation"]
        floor, line = int(o["census_floor_processes"]), int(o["census_alert_processes"])
        with self.lock:
            groups, limits = {}, {}
            for s in [x for x in self.sessions.values() if x.desktop]:
                try:
                    groups[s.key] = s.job.pids()
                except OSError:
                    continue
                if s.limits and s.limits.get("processes"):
                    limits[s.key] = s.limits["processes"]
        obs = self.app_obs
        if obs is not None:
            groups.update(obs.members(table))
        counted = {key: sensors.census(pids, table) for key, pids in groups.items()}
        alerts = self.census_alerts
        alerts &= {(kind, key) for key in counted for kind in ("process_census", "process_limit")}
        said = []
        for key, c in counted.items():
            n, top = c["n"], ", ".join(f"{k} {x}" for x, k in c["top"])
            for kind, at in (("process_census", line), ("process_limit", limits.get(key))):
                if at is None:
                    continue
                if n < 0.8 * at:
                    alerts.discard((kind, key))
                elif n >= (at if kind == "process_census" else 0.95 * at) and (kind, key) not in alerts:
                    alerts.add((kind, key))
                    if kind == "process_census":
                        p = c["parent"]
                        reason = (f"{n} processes, the census alert is at {at}: {top}" + (
                            f"; {p[1] + ' ' if p[1] else ''}pid {p[0]} started {p[2]} of them" if p else ""))
                    else:
                        reason = (f"{n} of {at} processes, 95% of the desktop process limit or more: at the limit a "
                                  f"new process in this job fails to start, and the running ones go on; most are {top}")
                    said.append((kind, key, at, {"processes": n, "top": c["top"], "parent": c["parent"]}, reason))
        with self.lock:
            for kind, key, at, readback, reason in said:
                self.decide(kind, key, requested=at, readback=readback, reason=reason)
            self.census = {k: c for k, c in counted.items() if c["n"] >= floor}
            self.census_fresh = True

    def gpu_loop(self):
        reader, source = sensors.GpuReader(), "none yet"
        while True:
            try:
                got = reader.read()
            except Exception as e:
                got, reader.error = None, str(e)
            src = got["source"] if got else None
            if src != source:
                self.log(f"GPU readings: {src or 'none'}" + (f" ({reader.error})" if reader.error else ""))
                source = src
            with self.lock:
                self.gpu, self.gpu_fresh = got, True
            if self.stop.wait(5.0):
                break
        reader.close()

    def disk_archive_loop(self):
        first = time.time() - 60
        while not self.stop.is_set():
            try:
                with disk_episode.Archive(self.disk_evidence_path, self.cfg["disk"]) as archive:
                    next_prune = 0
                    while not self.stop.is_set():
                        now = time.time()
                        if now >= next_prune:
                            archive.prune(now, self.cfg["ledger"]["archive_days"])
                            next_prune = now + 86400
                        last = archive.cursor()
                        start = first if last is None else math.nextafter(last, math.inf)
                        stream = self.ledger.history(start)
                        try:
                            rows = list(itertools.islice(stream, 120))
                        finally:
                            stream.close()
                        if rows:
                            archive.ingest(rows)
                        self.stop.wait(0.1 if len(rows) == 120 else 3)
            except Exception as exc:
                self.log(f"disk episode archive: {exc}; retrying from saved ledger")
                self.stop.wait(5)

    def _wait_tick(self, wait_s):
        end = time.monotonic() + max(0.0, float(wait_s))
        wake = getattr(self, "_tick_wake", None)
        if wake is None:
            self.stop.wait(wait_s)
            return
        while not self.stop.is_set():
            rem = end - time.monotonic()
            if rem <= 0:
                return
            if wake.wait(min(rem, 0.20)):
                wake.clear()
                return

    def _on_foreground_event(self, fg):
        if not fg or not self.control or self.stop.is_set():
            return
        now = time.monotonic()
        exe_low = (fg.get("exe") or "").lower()
        dem = getattr(self, "_bg_demoter", None)
        if self.desktop_on and dem is not None:
            try:
                events = dem.fast_foreground_check(fg)
            except Exception:
                events = []
            if events:
                with self.lock:
                    self._fg_event_stats["restore_triggers"] += len(events)
                    for ev in events:
                        self.decide(ev["kind"], ev["target"], readback=ev["readback"], reason=ev["reason"],
                                    policy_version=self._active_policy_version())
        wake_tick = False
        if exe_low in EP.VOICE_DICTATION_IMAGES:
            self._voice_active_until = max(getattr(self, "_voice_active_until", 0.0), now + 4.0)
            self._fg_event_wake_until = max(getattr(self, "_fg_event_wake_until", 0.0), now + 2.0)
            with self.lock:
                self._fg_event_stats["voice_triggers"] += 1
            wake_tick = True
        elif exe_low in EP._IME_SET or exe_low in EP._SCREENSHOT_SET or exe_low in SHELL_UI_IMAGES:
            self._fg_event_wake_until = max(getattr(self, "_fg_event_wake_until", 0.0), now + 1.5)
            with self.lock:
                self._fg_event_stats["shell_triggers"] += 1
            wake_tick = True
        if wake_tick and self._is_active_mr():
            smp = self.sample
            if smp is not None and (smp.cpu_busy or 0.0) >= 0.70 and now - getattr(self, "_last_tick_wake", 0.0) >= 0.25:
                self._last_tick_wake = now
                with self.lock:
                    self._fg_event_stats["tick_wakes"] += 1
                wake = getattr(self, "_tick_wake", None)
                if wake is not None:
                    wake.set()

    def bg_app_loop(self):
        last_sweep = 0.0
        while not self.stop.is_set():
            dem = getattr(self, "_bg_demoter", None)
            if dem is None:
                return
            try:
                if not self.control or not self.desktop_on:
                    for ev in dem.restore_all("control or desktop off"):
                        with self.lock:
                            self.decide(ev["kind"], ev["target"], readback=ev["readback"], reason=ev["reason"],
                                        policy_version=self._active_policy_version())
                    self.stop.wait(0.5)
                    continue
                for ev in dem.fast_foreground_check():
                    with self.lock:
                        self.decide(ev["kind"], ev["target"], readback=ev["readback"], reason=ev["reason"],
                                    policy_version=self._active_policy_version())
                now = time.monotonic()
                if now - last_sweep >= 2.0:
                    last_sweep = now
                    with self.lock:
                        own = self.own_pids()
                        gov = self.members()
                    for ev in dem.sweep(now, own_pids=own, governed_pids=gov):
                        with self.lock:
                            self.decide(ev["kind"], ev["target"], readback=ev["readback"], reason=ev["reason"],
                                        policy_version=self._active_policy_version())
            except Exception:
                self.log("bg_app_loop failed: " + traceback.format_exc(limit=3).replace("\n", " | "))
            watcher = getattr(self, "_fg_watcher", None)
            wait_s = 0.50 if (watcher is not None and watcher.mode == "event_hook") else 0.20
            self.stop.wait(wait_s)

    def run_forever(self):
        wj.set_own_priority("above_normal")
        self.start_deadman()
        self.open_tree()
        if self.quiet:
            for worker in (self.quiet.bridge.poll, self.quiet.bridge.writer):
                threading.Thread(target=worker, args=(self.stop,), daemon=True).start()
        if self.probe_enabled:
            self.start_probe()
            t0 = time.monotonic()
            while self.probe_last is None and time.monotonic() - t0 < 3:
                time.sleep(0.1)
        server = ExclusiveHTTPServer(("127.0.0.1", self.port), make_handler(self))
        try:
            self.disk_tracker.episode = disk_episode.read_current(self.disk_evidence_path)
            if self.disk_tracker.episode:
                self.disk_tracker.last_t = self.disk_tracker.episode["last_sample"]
        except (OSError, sqlite3.Error) as exc:
            self.log(f"disk episode read failed at startup: {exc}")
        self._fg_watcher = ForegroundEventWatcher(self._on_foreground_event)
        if self._fg_watcher.start():
            self.log("foreground events: Win32 SetWinEventHook active")
        else:
            st = self._fg_watcher.status()
            self.log(f"foreground events: poll fallback ({st.get('error') or 'unavailable'})")
        loops = [self.tick_loop, self.admit_loop, self.accept_loop, server.serve_forever, self.desktop_loop,
                 self.bg_app_loop, self.census_loop, self.disk_loop, self.disk_archive_loop]
        if getattr(self, "_abs_act", None) is not None and not getattr(self, "shadow_mode", False):
            loops.append(self.abs_loop)
        if self.apps_enabled:
            loops += [self.apps_loop, self.gpu_loop]
        for f in loops:
            threading.Thread(target=f, daemon=True).start()
        atomic_write_text(self.home / "daemon.json", json.dumps({
            "pid": os.getpid(), "instance": self.instance, "pipe": pipe_name(self.instance), "port": self.port,
            "world_cpus": self.world, "started": time.time()}))
        self.log(f"Guardian {self.instance} up: pipe {pipe_name(self.instance)}, dashboard http://127.0.0.1:{self.port}/")
        try:
            self.wait_for_shutdown()
        except KeyboardInterrupt:
            self.shutdown()

    def wait_for_shutdown(self, limit_s=30.0):
        """shutdown() sets stop first, lifts every limit, then ends the process itself. Returning as soon as stop is
        set ended the interpreter under it: with 12 sessions a clean stop had lifted 0 or 1 of them (issue #18)."""
        while not self.stop.wait(0.5):
            pass
        time.sleep(limit_s)
        self.log(f"the shutdown did not finish in {limit_s:g} s")


# ---- process relaunch helpers --------------------------------------------------------------------------------
def stdout_path():
    try:
        return wj.disk_file_path(sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        return None


def relaunch_command(log):
    utf8 = ["-X", "utf8"] if sys.flags.utf8_mode else []
    return subprocess.list2cmdline([CONHOST, "--headless", sys.executable, *utf8, *sys.orig_argv[1:],
                                    "--stay-in-job", "--log", log])


def relaunch_outside_job(cmd):
    env = dict(os.environ, GUARDIAN_RELAUNCH_COMMAND=cmd, GUARDIAN_RELAUNCH_CWD=os.getcwd())
    try:
        r = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", WMI_CREATE], env=env,
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=30,
                           creationflags=CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired:
        raise OSError("powershell did not answer within 30 s") from None
    if r.returncode:
        raise OSError(f"powershell exited with {r.returncode}: {' '.join(r.stderr.split())[:300]}")
    code, _, pid = r.stdout.strip().partition(" ")
    if code != "0":
        raise OSError(f"Win32_Process.Create returned {code or 'nothing'}")
    return int(pid)


def leave_job(stay):
    if not wj.in_job(os.getpid()):
        return False
    log = None if stay else stdout_path()
    cmd = relaunch_command(log) if log else ""
    why = ("--stay-in-job keeps it there" if stay else
           "with stdout going to a file it would start again outside" if not log else
           "it stays there because conhost would expand %NAME% in its command line" if "%" in cmd else "")
    if why:
        print("[guardian] warning: the daemon runs inside a job, so runs started through srun or gagent cannot enter "
              "Guardian's jobs once it adopts a process from outside that job; " + why, file=sys.stderr, flush=True)
        return False
    print("[guardian] leaving the job: starting again outside it through WMI", flush=True)
    try:
        pid = relaunch_outside_job(cmd)
    except (OSError, ValueError) as e:
        print(f"[guardian] warning: could not leave the job, so runs started through srun or gagent may not enter "
              f"Guardian's jobs ({e})", file=sys.stderr, flush=True)
        return False
    if not exited_within(pid, 3.0):
        return True
    sys.stdout.flush()
    os.lseek(sys.stdout.fileno(), 0, os.SEEK_END)
    print(f"[guardian] warning: the copy started outside the job (conhost pid {pid}) exited at once, so this one runs "
          f"in place and runs started through srun or gagent may not enter Guardian's jobs", file=sys.stderr,
          flush=True)
    return False


def exited_within(pid, seconds):
    h = wj.open_waitable(pid)
    if not h:
        return True
    try:
        return wj.WaitForSingleObject(h, int(seconds * 1000)) == 0
    finally:
        wj.CloseHandle(h)


def open_log(path, wait=30.0):
    t0 = time.monotonic()
    while True:
        try:
            return open(path, "a", buffering=1, errors="backslashreplace")
        except PermissionError:
            if time.monotonic() - t0 > wait:
                raise
            time.sleep(0.1)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Guardian daemon: one big job for agent work, foreground first.")
    ap.add_argument("--instance", default="main")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--world-cpus", type=int, help="miniature world: pool and probe use only the top N CPUs")
    ap.add_argument("--initial-cap", type=float)
    ap.add_argument("--max-cap", type=float, help="upper cap in percent of the world (default 95)")
    ap.add_argument("--policy", metavar="FILE", help='JSON merged over the policy defaults, e.g. '
                    '{"cpu": {"decrease_factor": 0.5}}; for experiments on a test instance')
    ap.add_argument("--no-probe", action="store_true")
    ap.add_argument("--no-apps", action="store_true")
    ap.add_argument("--desktop", choices=("on", "off"), default=None,
                    help="put the Claude, Codex and Cursor apps' agent CLIs and Cursor's agent commands in desktop "
                         "jobs (default: startup.json or on for main only)")
    ap.add_argument("--stay-in-job", action="store_true", help="never start again outside the job this runs in")
    ap.add_argument("--log", metavar="PATH", help="append stdout and stderr to PATH")
    ap.add_argument("--policy-engine", choices=("policy7", "mr_headway"), default=None,
                    help="control engine: policy7 or mr_headway (default: startup.json or policy7)")
    ap.add_argument("--shadow", action="store_true",
                    help="with --policy-engine mr_headway, compute and log mr_shadow decisions without actuating")
    ap.add_argument("--abs", dest="abs_mode", choices=("off", "io", "full"), default=None,
                    help="ABS pulse actuator mode when using mr_headway (default: startup.json or io)")
    ap.add_argument("--mem-probe-mib", type=int, default=None,
                    help="DDR5 probe working set MiB (default: startup.json, 256 for mr_headway, 0 for policy7)")
    a = ap.parse_args(argv)
    if a.log:
        sys.stdout = sys.stderr = open_log(a.log)
    if ping(a.instance):
        print(f"Guardian {a.instance} is already running", file=sys.stderr)
        return 1
    scfg = load_startup_config(home_dir(a.instance))
    policy_engine = a.policy_engine if a.policy_engine is not None else scfg.get("policy_engine", "policy7")
    abs_mode = a.abs_mode if a.abs_mode is not None else scfg.get("abs_mode", "io")
    mem_probe_mib = a.mem_probe_mib if a.mem_probe_mib is not None else scfg.get("mem_probe_mib")
    desktop = (None if a.desktop is None else a.desktop == "on")
    if desktop is None and "desktop" in scfg:
        desktop = scfg["desktop"]
    try:
        over = P.check_over(json.loads(Path(a.policy).read_text(encoding="utf-8-sig"))) if a.policy else {}
    except (OSError, ValueError) as e:
        print(f"Guardian {a.instance}: bad --policy {a.policy}: {e}", file=sys.stderr)
        return 2
    if argv is None and leave_job(a.stay_in_job):
        return 0
    if a.max_cap:
        over = P.merged(over, {"cpu": {"maximum_cap_percent": a.max_cap}})
    if over:
        print(f"policy over the defaults: {json.dumps(over)}", flush=True)
    try:
        Guardian(a.instance, a.world_cpus, a.initial_cap, over, a.port, not a.no_probe, not a.no_apps,
                 desktop, policy_engine=policy_engine, shadow=a.shadow, abs_mode=abs_mode,
                 mem_probe_mib=mem_probe_mib).run_forever()
    except StartRefused as e:
        print(f"Guardian {a.instance} refused to start: {e}", file=sys.stderr)
        return 2
    return 0
