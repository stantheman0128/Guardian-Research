"""Shared types, atomic secret/file helpers, birth-verified PID override registry, and process predicates."""
import ctypes
import os
import secrets
import subprocess
import threading
import time
import uuid
from enum import Enum
from pathlib import Path

from . import exempt_protection as EP
from . import providers as PV
from . import winjob as wj

PROVIDERS = ("claude", "codex", "cursor", "grok", "gemini", "antigravity", "other")
CREATE_NO_WINDOW, CREATE_NEW_CONSOLE = 0x08000000, 0x00000010
GiB, MiB = 2**30, 2**20
FALL_RECORD_GIB_PER_MIN = 0.5
DISK_RECORD_BUSY, DISK_RECORD_MS = 50, 10
DISK_PEAK_BUSY = 95
IO_NOW_SECONDS, DISK_FREE_EVERY, DISK_FREE_KEEP = 4, 60, 180
IDLE_SESSION_TTL_S = 600.0
MAX_SESSIONS = 256

_H1_PRIORITY_CLASSES = {"below_normal": 0x4000, "normal": 0x20, "idle": 0x40}


class ControlMode(Enum):
    ACTIVE = "active"
    ROLLED_BACK = "rolled_back"
    SHUTTING_DOWN = "shutting_down"


def physical_peak(reading):
    """Test all devices before the latency-ranked choice can hide a saturated peer."""
    return any(x["busy"] >= DISK_PEAK_BUSY or max(x["read_ms"], x["write_ms"]) >= DISK_RECORD_MS
               for x in (reading or {}).get("disks", {}).values())


def atomic_write_text(path, text, encoding="utf-8"):
    """Write text to a unique sibling temp file, fsync, and atomically replace path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with open(tmp, "w", encoding=encoding, newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _is_valid_hex_secret(val, nbytes):
    if len(val) != nbytes * 2:
        return False
    try:
        bytes.fromhex(val)
        return True
    except ValueError:
        return False


def secret(path, nbytes):
    """Per-user secret in the profile directory; regenerates atomically if missing or truncated/corrupt."""
    path = Path(path)
    if path.exists():
        try:
            existing = path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            existing = ""
        if _is_valid_hex_secret(existing, nbytes):
            return existing
    fresh = secrets.token_hex(nbytes)
    atomic_write_text(path, fresh, encoding="ascii")
    return fresh


def safe(name, default="default"):
    s = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in str(name or ""))[:48]
    return s or default


def process_birth(pid):
    """Return creation FILETIME for live pid, or None if unavailable."""
    try:
        h = wj.open_waitable(int(pid))
    except (OSError, TypeError, ValueError, ctypes.ArgumentError):
        return None
    if not h:
        return None
    try:
        if wj.has_exited(h):
            return None
        b = wj._process_birth(h)
        return b if isinstance(b, int) and not isinstance(b, bool) else None
    except (OSError, TypeError, ValueError, ctypes.ArgumentError):
        return None
    finally:
        try:
            wj.CloseHandle(h)
        except (OSError, TypeError, ValueError, ctypes.ArgumentError):
            pass


class PidOverrideRegistry:
    """Birth-verified per-PID I/O priority overrides so recycled PIDs are never throttled or restored."""

    def __init__(self):
        self._entries = {}  # pid -> (birth_filetime_or_None, prio)

    def set_io(self, pid, prio):
        pid = int(pid)
        birth = process_birth(pid)
        self._entries[pid] = (birth, prio)

    def get(self, pid, default=None):
        entry = self._entries.get(int(pid))
        return entry[1] if entry is not None else default

    def __contains__(self, pid):
        return int(pid) in self._entries

    def __len__(self):
        return len(self._entries)

    def pop(self, pid, default=None):
        entry = self._entries.pop(int(pid), None)
        return entry[1] if entry is not None else default

    def clear(self):
        self._entries.clear()

    def prune(self, live_members):
        live = {int(p) for p in live_members}
        self._entries = {p: v for p, v in self._entries.items() if p in live}

    def restore_pid(self, pid, target_prio, *, live_members=None):
        """Restore target_prio only if pid is still alive and matches recorded birth FILETIME."""
        pid = int(pid)
        entry = self._entries.pop(pid, None)
        if entry is None:
            return False
        if live_members is not None and pid not in live_members:
            return False
        birth, _ = entry
        if birth is not None:
            cur_birth = process_birth(pid)
            if cur_birth is None or cur_birth != birth:
                return False
        return bool(wj.set_io_priority(pid, target_prio))

    def restore_all(self, target_prio, *, pids=None, live_members=None):
        targets = list(self._entries.keys()) if pids is None else [int(p) for p in pids if int(p) in self._entries]
        restored = []
        for pid in targets:
            if self.restore_pid(pid, target_prio, live_members=live_members):
                restored.append(pid)
        return restored

    def as_dict(self):
        return {p: prio for p, (_, prio) in self._entries.items()}


def _set_process_priority(pid, name):
    """Apply a CPU priority class directly to pid with minimal PROCESS_SET_INFORMATION access."""
    prio = _H1_PRIORITY_CLASSES.get(name)
    if prio is None:
        return False
    h = wj.OpenProcess(wj.PROCESS_SET_INFORMATION, False, int(pid))
    if not h:
        return False
    try:
        return bool(wj.SetPriorityClass(h, prio))
    finally:
        wj.CloseHandle(h)


def _desktop_fast_hosts(table, path_fn):
    """Find desktop host PIDs eligible for 100 ms direct-child fast catch (Antigravity + Codex)."""
    hosts = set()
    for pid, (ppid, image) in table.items():
        img = (image or "").lower()
        if img == "language_server.exe":
            if PV.app_among(ppid, table, path_fn) == "Antigravity app":
                hosts.add(pid)
        elif img == "codex.exe":
            if PV.app_among(ppid, table, path_fn) == "Codex app":
                hosts.add(pid)
                continue
            path = (path_fn(pid) or "") if path_fn else ""
            if PV.CODEX_PACKAGED_BACKEND.fullmatch(path) or PV.DESKTOP_CLIS["codex"][1] in path.lower():
                hosts.add(pid)
    return hosts


def _safe_cmdline(pid):
    """Read a Chrome process command line in memory only as a string (never logged or stored)."""
    try:
        import psutil
        return subprocess.list2cmdline(psutil.Process(int(pid)).cmdline())
    except Exception:
        return ""


def _interactive_exempt_reason(pid, table, path_fn):
    """Return a concise refusal reason if pid is a protected interactive desktop assistant."""
    if pid not in table:
        return None
    procs = []
    cur = pid
    seen = set()
    while cur is not None and cur in table and cur not in seen:
        seen.add(cur)
        ppid, image = table[cur]
        exe = image or ""
        try:
            full_path = path_fn(cur) if path_fn else None
        except Exception:
            full_path = None
        base = (exe or (os.path.basename(full_path) if full_path else "")).lower()
        cmdline = _safe_cmdline(cur) if base in ("chrome.exe", "chrome_proxy.exe") else ""
        procs.append(EP.ProcessDescriptor(pid=cur, ppid=ppid, exe=exe, path=full_path or "", cmdline=cmdline))
        cur = ppid
    try:
        decisions = EP.classify_tree(procs)
    except Exception:
        return None
    dec = decisions.get(pid)
    if dec is not None and dec.exempt and dec.outside_all_agents:
        return f"{dec.exe} is a protected interactive {dec.category} process and stays outside Guardian's jobs"
    return None


_PROTECTED_UTILITY_IMAGES = frozenset((
    "raycast.exe",
    "raycast.uiaccess.exe",
    "asus_framework.exe",
    "armourysocketserver.exe",
    "armouryswagent.exe",
    "armouryhtmldebugserver.exe",
    "armourycrate.service.exe",
    "asusfancontrolservice.exe",
))


def is_protected_utility(pid, table):
    """True for OEM hardware/launcher utilities that must never enter agent jobs or H1 fallback."""
    return (table.get(pid, (None, ""))[1] or "").lower() in _PROTECTED_UTILITY_IMAGES


def sweep_targets(pids, table, path, own=(), skip=()):
    """The children that join an adopted CLI's job: not Guardian's own, skipped, desktop app, or interactive exempt."""
    return [p for p in pids if p not in own and p not in skip
            and not is_protected_utility(p, table)
            and not PV.app_among(p, table, path)
            and not _interactive_exempt_reason(p, table, path)]


def desktop_sweep(pid, table, path, own=()):
    """The children that join a desktop CLI's job, cutting the table at the CLI so only apps beneath it exclude."""
    if pid not in table:
        return []
    cut = dict(table)
    cut[pid] = (None, table[pid][1])
    return sweep_targets(wj.descendants(pid, cut)[1:], cut, path, own)


def describe(argv):
    """Dashboard label and profile fingerprint from the first words only (never stores full command lines)."""
    raw = argv[2].split() if len(argv) >= 3 and argv[1] == "-c" else argv
    words = [os.path.basename(w.rstrip("/\\")) or w for w in raw]
    label = " ".join(words[:3])[:60]
    plain = [w for w in words[1:] if not w.startswith("-")]
    head = " ".join(words[:1] + plain[:1]).lower()
    return label, head


class Cancelled(Exception):
    pass


class SpawnError(Exception):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


class StartRefused(Exception):
    pass


def taken_reason(e):
    """Why Guardian will not use a named job that was already there (wj.JobTaken), for logs and refusals."""
    who = (f"processes {', '.join(map(str, e.pids))} are in it" if e.pids else
           "no process is in it" if e.pids == [] else "its processes cannot be read")
    if isinstance(e, wj.NameRedirected) and e.real and e.expected:
        return (f"the name of job {e.name} leads to {e.real} instead of {e.expected}, so a symbolic link at the name "
                f"redirects it, and Guardian refuses the name")
    if isinstance(e, wj.NameRedirected):
        return (f"Guardian could not read where the name of job {e.name} leads, so it cannot rule out a symbolic link "
                f"there and refuses the name")
    if isinstance(e, wj.NameNotJob):
        return (f"the name of job {e.name} is held by an object that is not a job, so some process still holds that "
                f"object open")
    if isinstance(e, wj.NameUnusable):
        return (f"Guardian could not create job {e.name}: {e.detail} (winerror {e.winerror}), and no job opens under "
                f"that name. Another process may hold a symbolic link or another object there, or this was a resource "
                f"error")
    if isinstance(e, wj.JobLocked):
        return (f"job {e.name} already exists, this process may not open it with full access, and some process holds "
                f"it open, for example a running daemon of this instance, a script reading it, or another process "
                f"that created it with a restrictive DACL; {who}")
    try:
        elevated = wj.is_elevated()
    except OSError:
        elevated = False
    if elevated:
        return (f"job {e.name} already exists; this daemon runs elevated, and an elevated open cannot tell Guardian's "
                f"DACL from a permissive one; {who}. Guardian still does not take over a job it did not create")
    return (f"job {e.name} already exists and its DACL lets other processes change it; {who}. Guardian never takes "
            f"over a job it did not create")


class Session:
    def __init__(self, provider, name, cls, job):
        self.provider, self.name, self.cls, self.job = provider, name, cls, job
        self.key = f"{provider}/{name}"
        self.paused = False
        self.applied = None
        self.usage = 0.0
        self.prev = None
        self.live_runs = 0
        self.t_last = time.time()
        self.desktop = False
        self.nested = False
        self.app_pids = set()
        self.exempt_until = None
        self.cls_before = None
        self.cpu_s = 0.0
        self.outside_done_s = 0.0
        self.limits = None
        self.git_seen = {}


class Run:
    def __init__(self, run_id, session, argv, cwd, env, console, est, src, unprofiled, label, fingerprint):
        self.run_id, self.session, self.argv, self.cwd, self.env = run_id, session, argv, cwd, env
        self.console, self.est_gib, self.est_source, self.unprofiled = console, est, src, unprofiled
        self.label, self.fingerprint = label, fingerprint
        self.state, self.reason, self.numbers = "queued", "", {}
        self.est_s, self.est_s_source = None, None
        self.outside = False
        self.t_request = time.monotonic()
        self.t_start = None
        self.admitted = threading.Event()
        self.cancelled = None
        self.job = self.proc = None
        self.commit_gib = 0.0
        self.coverage = None
        self.send_lock = threading.Lock()


class Adopted:
    """A CLI that was already running when it asked to join. Never cancelled from here; ends when it exits."""

    def __init__(self, run_id, session, pid, handle, label, coverage):
        self.run_id, self.session, self.pid, self.handle = run_id, session, pid, handle
        self.label, self.coverage = label, coverage
        self.state, self.est_gib, self.est_source, self.commit_gib = "adopted", 0.0, "adopted", 0.0
        self.proc = self.job = self.cancelled = None
