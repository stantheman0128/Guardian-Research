"""Drop-in, zero-invasive integration bridge between Guardian daemon telemetry and MR-Headway.

Pure adapter layer: ZERO Win32 calls, ZERO writes to Guardian's live ledger, ZERO command-text
or executable-name hardcoding for resource-class inference, and strict ``?mode=ro`` enforcement
for offline shadow replay.

Attribution:
  * Core scheduling concepts belong to Stan (see guardian/multires_scheduler.py).
  * This adapter, its online inference thresholds, actuator fallback translator, and shadow
    replay CLI were implemented by an AI agent (daemon-bridge, Antigravity swarm, 2026-12-20)
    as a prototype pending Stan's review and final opt-in.

Public surface:
  * infer_resource_class(cpu_cores, ram_gib, io_mib_s, write_frac) -> str
  * apps_anomaly_check(apps, ncpu) -> dict
  * pick_disk_metrics(disk_reading) -> dict
  * readings_to_sample(...) -> MultiResSample
  * session_to_task(session_key, session_info, ...) -> AgentTask
  * is_io_rate_unsupported_error(err) -> bool
  * ActuatorTranslator / translate_decision(...) -> dict
  * open_ledger_ro(db_path, timeout=5.0) -> sqlite3.Connection
  * run_shadow_replay(db_path, shadow_hours=24.0, ncpu=16, ...) -> dict
  * CLI: python -B -m guardian.multires_daemon_adapter --shadow-hours 24 --out <path>
"""
import argparse
import collections
import datetime
import json
import math
import os
import re
import sqlite3
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import multires_scheduler as _ms
from .multires_scheduler import (
    FRAME_PERIOD_MS,
    IO_PRIORITIES,
    RESOURCE_CLASSES,
    AgentTask,
    Decision,
    MRConfig,
    MRHeadwayController,
    MultiResSample,
    TaskAction,
    clamp,
    num,
)

ADAPTER_VERSION = "mr-headway-daemon-adapter/1"
DEFAULT_DB_PATH = Path.home() / ".guardian" / "main" / "guardian.sqlite3"
NTSTATUS_NOT_SUPPORTED_U32 = 0xC00000BB
NTSTATUS_NOT_SUPPORTED_I32 = NTSTATUS_NOT_SUPPORTED_U32 - (1 << 32)  # -1073741637
_NTSTATUS_RE = re.compile(r"0x0*c00000bb\b", re.IGNORECASE)
RATE_UNIT_BYTES = 8192  # winjob.IO_RATE_UNIT: MaxIops counts in 8 KiB (measured 2026-12-22)
MIB_BYTES = float(1 << 20)

CLASS_WEIGHTS = {
    "focus": 8.0,
    "normal": 5.0,
    "batch": 2.0,
    "exempt": 8.0,
}

# Online inference trial thresholds (pure observed numerics; zero command-text matching).
DEFAULT_INFERENCE_THRESHOLDS = {
    "io_heavy_mib_s": 20.0,       # aligned with MRConfig.io_rate_min_obs_mib_s
    "io_write_burst_mib_s": 10.0, # moderate write rate that builds dirty backlog
    "io_write_burst_frac": 0.70,
    "io_mod_mib_s": 5.0,
    "mem_heavy_gib": 1.0,         # aligned with MRConfig.ram_ref_gib
    "mem_mod_gib": 0.5,
    "cpu_heavy_cores": 1.5,
}

COLUMNS = (
    "t", "mode", "cap", "cpu_busy", "pool_cores", "available_gib",
    "commit_headroom_gib", "experience", "probe", "sessions", "apps",
)


# ---- privacy / numeric helpers ---------------------------------------------------------------------------------

def _basename_only(value: Any) -> Optional[str]:
    """Return only an image basename (never directories, command lines, or window titles)."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    # Split on both Windows and POSIX separators without touching the filesystem.
    base = s.replace("/", "\\").rsplit("\\", 1)[-1].strip()
    if not base or len(base) > 128 or " " in base:
        return None
    return base


def _nonneg(v: Any) -> Optional[float]:
    f = num(v)
    if f is None:
        return None
    return 0.0 if f < 0.0 else f


def _parse_json_safe(raw: Any, fallback: Any = None) -> Any:
    if raw is None:
        return fallback
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8", errors="replace")
        except Exception:
            return fallback
    if not isinstance(raw, str):
        return fallback
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return fallback


def _parse_experience(expr: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(expr, str) or "/" not in expr:
        return None, None
    lv, kd = expr.split("/", 1)
    return (None if lv in ("", "-") else lv), (None if kd in ("", "-") else kd)


# ---- online resource-class inference (ZERO command-text hardcoding) --------------------------------------------

def infer_resource_class(
    cpu_cores: Any = None,
    ram_gib: Any = None,
    io_mib_s: Any = None,
    write_frac: Any = None,
    thresholds: Optional[Dict[str, float]] = None,
) -> str:
    """Infer an MR-Headway resource class strictly from observed numeric telemetry.

    Returns one of ``RESOURCE_CLASSES`` (``cpu_light``, ``cpu_heavy``, ``mem_heavy``,
    ``io_heavy``, ``mixed``). Never inspects command strings, executable names, or paths.
    Unknown / all-missing telemetry maps conservatively to ``mixed``.
    """
    th = DEFAULT_INFERENCE_THRESHOLDS if thresholds is None else {**DEFAULT_INFERENCE_THRESHOLDS, **thresholds}
    cpu = _nonneg(cpu_cores)
    ram = _nonneg(ram_gib)
    io = _nonneg(io_mib_s)
    wf = num(write_frac)
    wf = clamp(wf, 0.0, 1.0) if wf is not None else None

    cpu_v = cpu or 0.0
    ram_v = ram or 0.0
    io_v = io or 0.0
    if cpu_v == 0.0 and ram_v == 0.0 and io_v == 0.0:
        return "mixed"

    is_io = (io_v >= th["io_heavy_mib_s"]) or (
        io_v >= th["io_write_burst_mib_s"] and wf is not None and wf >= th["io_write_burst_frac"]
    )
    is_mem = ram_v >= th["mem_heavy_gib"]
    is_cpu_heavy = cpu_v >= th["cpu_heavy_cores"]

    active_heavy = int(is_io) + int(is_mem) + int(is_cpu_heavy)
    if active_heavy >= 2:
        return "mixed"
    if is_io:
        return "io_heavy"
    if is_mem:
        return "mem_heavy"
    if is_cpu_heavy:
        return "cpu_heavy"

    # Mild / moderate single-channel activity.
    if io_v >= th["io_mod_mib_s"] and ram_v < th["mem_mod_gib"]:
        return "io_heavy"
    if ram_v >= th["mem_mod_gib"] and io_v < th["io_mod_mib_s"]:
        return "mem_heavy"
    if cpu_v > 0.0 and io_v < th["io_mod_mib_s"] and ram_v < th["mem_mod_gib"]:
        return "cpu_light"
    return "mixed"


# ---- sensor mappers --------------------------------------------------------------------------------------------

def apps_anomaly_check(apps: Any, ncpu: int = 16) -> Dict[str, Any]:
    """Summarize ``apps`` entries while guarding against ``len(apps) > 16`` or ``sum(cores) > ncpu`` anomalies."""
    n_raw = num(ncpu)
    n_limit = max(1, int(n_raw)) if n_raw is not None else 16
    if not isinstance(apps, list):
        return {
            "count": 0,
            "raw_cores": 0.0,
            "clamped_cores": 0.0,
            "entries_gt_ncpu": False,
            "cores_gt_ncpu": False,
            "invalid_entries": 0,
        }
    raw_cores = 0.0
    invalid = 0
    for item in apps:
        if not isinstance(item, dict):
            invalid += 1
            continue
        c = _nonneg(item.get("cores"))
        if c is not None:
            raw_cores += c
    return {
        "count": len(apps),
        "raw_cores": round(raw_cores, 4),
        "clamped_cores": round(min(float(n_limit), raw_cores), 4),
        "entries_gt_ncpu": len(apps) > n_limit,
        "cores_gt_ncpu": raw_cores > float(n_limit) + 1e-6,
        "invalid_entries": invalid,
    }


def _disk_rank(entry: Dict[str, Any]) -> Tuple[float, float, float]:
    rm = _nonneg(entry.get("read_ms")) or 0.0
    wm = _nonneg(entry.get("write_ms")) or 0.0
    busy = _nonneg(entry.get("busy")) or 0.0
    q = _nonneg(entry.get("queue")) or 0.0
    return (max(rm, wm), busy, q)


def pick_disk_metrics(disk_reading: Any) -> Dict[str, Any]:
    """Normalize either a live ``DiskReader.read()`` dict or a ledger ``extra['disk']`` dict."""
    out: Dict[str, Any] = {
        "busy": None,
        "read_ms": None,
        "write_ms": None,
        "queue": None,
        "reads_s": None,
        "writes_s": None,
        "read_mib_s": None,
        "write_mib_s": None,
        "modified_gib": None,
        "share": None,
        "rung": None,
        "level": None,
        "experience": None,
        "calm": None,
        "has_physical": False,
        "physical_complete": None,
        "has_io_scope": False,
    }
    if not isinstance(disk_reading, dict):
        return out

    out["modified_gib"] = _nonneg(disk_reading.get("modified_gib"))
    out["share"] = num(disk_reading.get("share"))
    if out["share"] is not None:
        out["share"] = clamp(out["share"], 0.0, 1.0)
    rung_v = num(disk_reading.get("rung"))
    out["rung"] = int(rung_v) if rung_v is not None else None
    out["level"] = disk_reading.get("level") if isinstance(disk_reading.get("level"), str) else None
    out["experience"] = disk_reading.get("experience") if isinstance(disk_reading.get("experience"), str) else None
    if isinstance(disk_reading.get("calm"), bool):
        out["calm"] = disk_reading["calm"]

    phys = disk_reading.get("physical")
    if isinstance(phys, dict) and phys:
        out["has_physical"] = True
    if "physical_complete" in disk_reading:
        out["physical_complete"] = disk_reading.get("physical_complete")
    elif "disk_counters_complete" in disk_reading:
        out["physical_complete"] = disk_reading.get("disk_counters_complete")
    out["has_io_scope"] = "io_scope" in disk_reading and disk_reading.get("io_scope") is not None

    # Pick worst physical disk entry if a dict of disks is supplied; otherwise read flat ledger keys.
    chosen: Optional[Dict[str, Any]] = None
    for map_key in ("physical", "disks"):
        dmap = disk_reading.get(map_key)
        if isinstance(dmap, dict) and dmap:
            cands = [v for v in dmap.values() if isinstance(v, dict)]
            if cands:
                chosen = max(cands, key=_disk_rank)
                break
    if chosen is None:
        chosen = disk_reading

    for k in ("busy", "read_ms", "write_ms", "queue", "reads_s", "writes_s", "read_mib_s", "write_mib_s"):
        out[k] = _nonneg(chosen.get(k))
    return out


def readings_to_sample(
    *,
    t: Any,
    dt: Any = 1.0,
    ncpu: int = 16,
    machine_cpus: Optional[int] = None,
    cpu_busy: Any = None,
    pool_cores: Any = None,
    avail_ram_gib: Any = None,
    commit_headroom_gib: Any = None,
    commit_fall_gib_per_min: Any = None,
    probe: Any = None,
    disk_reading: Any = None,
    foreground: Any = None,
    fg_active: Optional[bool] = None,
    fg_mem_touch_p95_ms: Any = None,
    hard_faults_s: Any = None,
    modified_rise_mib_s: Any = None,
    agent_io_share: Any = None,
    sample_dict: Optional[Dict[str, Any]] = None,
    probe_t: Any = None,
) -> MultiResSample:
    """Convert live Guardian daemon readings (or one ledger row dict) into a clean ``MultiResSample``."""
    sd = sample_dict if isinstance(sample_dict, dict) else {}
    t_val = num(t if t is not None else sd.get("t"))
    dt_val = num(dt)
    ncpu_raw = num(ncpu if ncpu is not None else sd.get("ncpu"))
    ncpu_v = max(1, int(ncpu_raw)) if ncpu_raw is not None else 16
    mcpu_raw = machine_cpus if machine_cpus is not None else sd.get("machine_cpus")
    mcpu_v = max(ncpu_v, int(num(mcpu_raw))) if num(mcpu_raw) is not None else None

    if cpu_busy is None:
        cpu_busy = sd.get("cpu_busy")
    if pool_cores is None:
        pool_cores = sd.get("pool_cores")
    if avail_ram_gib is None:
        avail_ram_gib = sd.get("available_gib", sd.get("avail_ram_gib"))
    if commit_headroom_gib is None:
        commit_headroom_gib = sd.get("commit_headroom_gib")
    if commit_fall_gib_per_min is None:
        commit_fall_gib_per_min = sd.get("commit_fall_gib_per_min", sd.get("commit_fall"))

    dk = pick_disk_metrics(disk_reading if disk_reading is not None else sd.get("disk"))
    share = agent_io_share if agent_io_share is not None else dk["share"]

    # Foreground probe lag -> 60 fps frame interval.
    fg_frame_p95_ms = None
    fg_frame_max_ms = None
    fg_frame_drop_pct = None
    pr = probe if probe is not None else sd.get("probe")
    if isinstance(pr, dict):
        lag95 = _nonneg(pr.get("lag_p95_ms"))
        lagmax = _nonneg(pr.get("lag_max_ms"))
        if lag95 is not None:
            fg_frame_p95_ms = FRAME_PERIOD_MS + lag95
        if lagmax is not None:
            fg_frame_max_ms = FRAME_PERIOD_MS + lagmax
        fg_frame_drop_pct = _nonneg(pr.get("drop_pct"))
        if fg_mem_touch_p95_ms is None:
            fg_mem_touch_p95_ms = pr.get("mem_touch_p95_ms")

    # Foreground active flag (basename only; never store window titles or paths).
    fg = foreground if foreground is not None else sd.get("foreground")
    if fg_active is None:
        if isinstance(fg, dict):
            fg_active_val = bool(_basename_only(fg.get("exe")))
        elif isinstance(fg, str):
            fg_active_val = bool(_basename_only(fg))
        elif isinstance(fg, bool):
            fg_active_val = fg
        else:
            fg_active_val = True
    else:
        fg_active_val = bool(fg_active)

    return MultiResSample(
        t=t_val if t_val is not None else 0.0,
        dt=dt_val if dt_val is not None and dt_val > 0 else 1.0,
        ncpu=ncpu_v,
        machine_cpus=mcpu_v,
        cpu_busy=num(cpu_busy),
        pool_cores=_nonneg(pool_cores),
        fg_frame_p95_ms=fg_frame_p95_ms,
        fg_frame_max_ms=fg_frame_max_ms,
        fg_frame_drop_pct=fg_frame_drop_pct,
        fg_disk_p95_ms=dk["read_ms"],  # proxy when cold-read probe is absent
        fg_mem_touch_p95_ms=_nonneg(fg_mem_touch_p95_ms),
        fg_probe_t=num(probe_t),
        avail_ram_gib=_nonneg(avail_ram_gib),
        commit_headroom_gib=num(commit_headroom_gib),
        commit_fall_gib_per_min=num(commit_fall_gib_per_min),
        hard_faults_s=_nonneg(hard_faults_s),
        disk_busy_pct=dk["busy"],
        disk_queue=dk["queue"],
        disk_read_ms=dk["read_ms"],
        disk_write_ms=dk["write_ms"],
        disk_reads_s=dk["reads_s"],
        modified_gib=dk["modified_gib"],
        modified_rise_mib_s=num(modified_rise_mib_s),
        fg_active=fg_active_val,
        agent_io_share=num(share),
    ).clean()


def _extract_session_field(info: Any, key: str, alt: Optional[str] = None) -> Any:
    if isinstance(info, dict):
        if key in info:
            return info[key]
        if alt and alt in info:
            return info[alt]
        return None
    if hasattr(info, key):
        return getattr(info, key)
    if alt and hasattr(info, alt):
        return getattr(info, alt)
    return None


def session_to_task(
    session_key: str,
    session_info: Any,
    *,
    now: float = 0.0,
    thresholds: Optional[Dict[str, float]] = None,
) -> AgentTask:
    """Convert a Guardian ``Session`` object, dict, or ledger ``[usage, cap]`` pair into an ``AgentTask``.

    Resource class is inferred strictly from observed numeric consumption (CPU cores, RAM GiB,
    I/O MiB/s, write fraction) — zero command-text or session-name hardcoding.
    """
    tid = str(session_key)
    sid = str(session_key)

    if isinstance(session_info, (list, tuple)):
        usage = _nonneg(session_info[0]) if len(session_info) >= 1 else 0.0
        obs_cpu = usage
        obs_ram = None
        obs_io = None
        obs_write = None
        write_frac = 0.5
        cls_name = "normal"
        est_dur = 60.0
        enqueue_t = now
        started_t = now
        progress = None
        explicit_weight = None
    else:
        obs_cpu = _nonneg(_extract_session_field(session_info, "obs_cpu_cores", "usage"))
        if obs_cpu is None:
            obs_cpu = _nonneg(_extract_session_field(session_info, "cpu_cores"))
        obs_ram = _nonneg(_extract_session_field(session_info, "obs_ram_gib", "ram_gib"))
        if obs_ram is None:
            obs_ram = _nonneg(_extract_session_field(session_info, "commit_gib"))
        obs_io = _nonneg(_extract_session_field(session_info, "obs_io_mib_s", "io_mib_s"))
        obs_write = _nonneg(_extract_session_field(session_info, "obs_write_mib_s", "write_mib_s"))
        wf = num(_extract_session_field(session_info, "write_frac"))
        if wf is None and obs_io and obs_io > 0 and obs_write is not None:
            wf = clamp(obs_write / obs_io, 0.0, 1.0)
        write_frac = clamp(wf, 0.0, 1.0) if wf is not None else 0.5
        cls_raw = _extract_session_field(session_info, "cls")
        cls_name = str(cls_raw) if isinstance(cls_raw, str) else "normal"
        explicit_weight = num(_extract_session_field(session_info, "weight"))
        est_dur_raw = _nonneg(_extract_session_field(session_info, "est_duration_s", "est_s"))
        est_dur = est_dur_raw if est_dur_raw and est_dur_raw > 0 else 60.0
        enq_raw = num(_extract_session_field(session_info, "enqueue_t", "t_last"))
        enqueue_t = enq_raw if enq_raw is not None else now
        st_raw = num(_extract_session_field(session_info, "started_t"))
        started_t = st_raw if st_raw is not None else now
        prog_raw = num(_extract_session_field(session_info, "progress"))
        progress = clamp(prog_raw, 0.0, 1.0) if prog_raw is not None else None
        tid_raw = _extract_session_field(session_info, "task_id")
        if tid_raw:
            tid = str(tid_raw)
        sid_raw = _extract_session_field(session_info, "session_id", "key")
        if sid_raw:
            sid = str(sid_raw)

    rclass = infer_resource_class(
        cpu_cores=obs_cpu,
        ram_gib=obs_ram,
        io_mib_s=obs_io,
        write_frac=write_frac,
        thresholds=thresholds,
    )
    weight = explicit_weight if explicit_weight is not None and explicit_weight > 0 else CLASS_WEIGHTS.get(cls_name, 5.0)

    return AgentTask(
        task_id=tid,
        session_id=sid,
        rclass=rclass,
        est_duration_s=est_dur,
        ram_gib=obs_ram if obs_ram is not None else 0.0,
        io_mib_s=obs_io if obs_io is not None else 0.0,
        cpu_cores=obs_cpu if obs_cpu is not None else 0.0,
        weight=weight,
        enqueue_t=enqueue_t,
        write_frac=write_frac,
        started_t=started_t,
        progress=progress,
        obs_cpu_cores=obs_cpu,
        obs_ram_gib=obs_ram,
        obs_io_mib_s=obs_io,
        obs_write_mib_s=obs_write,
    ).norm()


# ---- actuator plan translator & 0xC00000BB fallback ------------------------------------------------------------

def is_io_rate_unsupported_error(err: Any) -> bool:
    """True when an exception/status represents NTSTATUS ``0xC00000BB`` from ``NtSetInformationJobObject``."""
    if err is None:
        return False
    if isinstance(err, int) and not isinstance(err, bool):
        return (err & 0xFFFFFFFF) == NTSTATUS_NOT_SUPPORTED_U32
    winerr = getattr(err, "winerror", None)
    if isinstance(winerr, int) and (winerr & 0xFFFFFFFF) == NTSTATUS_NOT_SUPPORTED_U32:
        return True
    msg = str(err)
    return bool(_NTSTATUS_RE.search(msg)) or ("STATUS_NOT_SUPPORTED" in msg) or ("STATUS_IMAGE_ALREADY_LOADED" in msg)


def io_rate_mib_s_to_iops(mib_s: Optional[float], block_bytes: int = RATE_UNIT_BYTES) -> Optional[int]:
    val = _nonneg(mib_s)
    if val is None:
        return None
    b = max(512, int(block_bytes))
    return max(1, int(round(val * MIB_BYTES / b)))


@dataclass
class ActuatorPlan:
    """Pure Guardian actuator command plan derived from one ``Decision`` (no Win32 calls)."""
    t: float
    controller: str
    pool_cap_pct: Optional[float]
    pool_priority: str
    io_priority: str
    memory_priority: str
    admission_open: bool
    admit: List[str]
    commands: List[Dict[str, Any]] = field(default_factory=list)
    k_io_recommended: Optional[int] = None
    k_io_fallback_active: bool = False
    notes: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ActuatorTranslator:
    """Stateful translator turning ``Decision`` objects into Guardian commands with graceful ``0xC00000BB`` fallback.

    When ``NtSetInformationJobObject(IoRateControl, ...)`` refuses with ``0xC00000BB``, the translator:
      1. Marks the target (or pool) unsupported without crashing.
      2. Replaces ``set_io_rate`` with ``io_priority='very_low'`` plus tightened ``K_io`` gating.
      3. Emits a structured fallback note once per target (suppresses per-tick log spam).
    """

    def __init__(self, io_rate_supported: bool = True, k_min: int = 1):
        self.io_rate_supported = bool(io_rate_supported)
        self.k_min = max(1, int(k_min))
        self.unsupported_targets: set = set()
        self._notified_targets: set = set()
        self.suppressed_repeats: int = 0
        self.fallback_events: int = 0

    def record_io_rate_error(self, err: Any, target: str = "*") -> Optional[Dict[str, Any]]:
        """Record a kernel error from ``Job.set_io_rate()``. Returns a structured note once on ``0xC00000BB``."""
        if not is_io_rate_unsupported_error(err):
            return None
        if target == "*":
            self.io_rate_supported = False
            self.unsupported_targets.clear()
            self._notified_targets.clear()
        elif len(self.unsupported_targets) >= 256:
            self.io_rate_supported = False
            self.unsupported_targets.clear()
            self._notified_targets.clear()
            target = "*"
        self.unsupported_targets.add(target)
        self.fallback_events += 1
        if target in self._notified_targets:
            self.suppressed_repeats += 1
            return None
        self._notified_targets.add(target)
        return {
            "code": "IO_RATE_UNSUPPORTED_FALLBACK",
            "ntstatus": f"{NTSTATUS_NOT_SUPPORTED_U32:#x}",
            "target": target,
            "fallback": ["io_priority=very_low", "k_io_gating"],
            "reason": "NtSetInformationJobObject(IoRateControl) unsupported on this job hierarchy",
        }

    def is_io_rate_supported(self, target: str = "*") -> bool:
        return not self._target_unsupported(target)

    def _target_unsupported(self, target: str) -> bool:
        return (not self.io_rate_supported) or ("*" in self.unsupported_targets) or (target in self.unsupported_targets)

    def translate(self, decision: Decision, *, io_rate_errors: Optional[Dict[str, Any]] = None,
                  machine_cpus: Optional[int] = None, ncpu: Optional[int] = None) -> ActuatorPlan:
        notes: List[Dict[str, Any]] = []
        for n in decision.notes:
            notes.append({"code": "CONTROLLER_NOTE", "message": str(n)})

        if io_rate_errors:
            for tgt, err in sorted(io_rate_errors.items()):
                note = self.record_io_rate_error(err, target=tgt)
                if note is not None:
                    notes.append(note)

        raw_k_io = num(decision.limits.get("K_io")) if isinstance(decision.limits, dict) else None
        k_io = int(raw_k_io) if raw_k_io is not None else None
        h_io_eff = num(decision.scores.get("h_io_eff")) if isinstance(decision.scores, dict) else None
        fallback_active = False
        commands: List[Dict[str, Any]] = []

        # Pool-level baseline settings.
        commands.append({
            "op": "pool_policy",
            "target": "AllAgents",
            "pool_cap_pct": decision.pool_cap_pct,
            "pool_priority": decision.pool_priority,
            "io_priority": decision.io_priority,
            "memory_priority": decision.memory_priority,
            "admission_open": decision.admission_open,
        })

        for tid in sorted(decision.actions.keys()):
            a_raw = decision.actions[tid]
            a = a_raw if isinstance(a_raw, TaskAction) else TaskAction(**dict(a_raw))

            if a.paused:
                commands.append({"op": "set_cpu_rate", "target": tid, "rate": 1, "reason": a.reason})
            elif a.cpu_cap_pct is not None:
                pct = clamp(a.cpu_cap_pct, 0.0, 100.0)
                if machine_cpus and ncpu and machine_cpus > 0 and ncpu > 0 and machine_cpus != ncpu:
                    pct = clamp(pct * (float(ncpu) / float(machine_cpus)), 0.0, 100.0)
                rate = max(1, min(10000, int(round(pct * 100.0))))
                commands.append({"op": "set_cpu_rate", "target": tid, "rate": rate,
                                 "cpu_cap_pct": a.cpu_cap_pct, "reason": a.reason})
            else:
                commands.append({"op": "clear_cpu_rate", "target": tid, "reason": a.reason})

            eff_io_prio = a.io_priority if a.io_priority in IO_PRIORITIES else decision.io_priority

            if a.io_rate_mib_s is not None:
                if self._target_unsupported(tid):
                    fallback_active = True
                    eff_io_prio = "very_low"
                    if tid not in self._notified_targets and "*" not in self._notified_targets:
                        note = self.record_io_rate_error(NTSTATUS_NOT_SUPPORTED_U32, target=tid)
                        if note is not None:
                            notes.append(note)
                    else:
                        self.suppressed_repeats += 1
                    commands.append({
                        "op": "set_io_priority",
                        "target": tid,
                        "io_priority": "very_low",
                        "fallback_from": "set_io_rate",
                        "requested_mib_s": round(a.io_rate_mib_s, 3),
                        "k_io_gate_fallback": True,
                        "reason": f"{a.reason}; 0xC00000BB fallback -> very_low + K_io gating",
                    })
                else:
                    iops = io_rate_mib_s_to_iops(a.io_rate_mib_s)
                    commands.append({
                        "op": "set_io_rate",
                        "target": tid,
                        "max_iops": iops,
                        "io_rate_mib_s": round(a.io_rate_mib_s, 3),
                        "reason": a.reason,
                    })
                    commands.append({
                        "op": "set_io_priority",
                        "target": tid,
                        "io_priority": eff_io_prio,
                        "reason": a.reason,
                    })
            elif a.io_priority in IO_PRIORITIES:
                commands.append({
                    "op": "set_io_priority",
                    "target": tid,
                    "io_priority": eff_io_prio,
                    "reason": a.reason,
                })

            if a.trim:
                commands.append({"op": "trim_working_set", "target": tid, "reason": a.reason})

        k_io_rec = k_io
        if fallback_active and k_io is not None:
            # Replace unenforceable rate-cap with tighter K_io admission gating.
            if h_io_eff is not None and h_io_eff < 0.15:
                k_io_rec = self.k_min
            else:
                k_io_rec = max(self.k_min, k_io - 1)
            commands.append({
                "op": "gate_k_io",
                "target": "io_gate",
                "k_io": k_io_rec,
                "previous_k_io": k_io,
                "reason": "0xC00000BB fallback: tighten K_io admission gate instead of IoRateControl",
            })

        return ActuatorPlan(
            t=decision.t,
            controller=decision.controller,
            pool_cap_pct=decision.pool_cap_pct,
            pool_priority=decision.pool_priority,
            io_priority=decision.io_priority,
            memory_priority=decision.memory_priority,
            admission_open=decision.admission_open,
            admit=list(decision.admit),
            commands=commands,
            k_io_recommended=k_io_rec,
            k_io_fallback_active=fallback_active,
            notes=notes,
        )


def translate_decision(
    decision: Decision,
    *,
    io_rate_supported: bool = True,
    io_rate_errors: Optional[Dict[str, Any]] = None,
    k_min: int = 1,
) -> Dict[str, Any]:
    """Stateless convenience wrapper around ``ActuatorTranslator.translate()``."""
    tr = ActuatorTranslator(io_rate_supported=io_rate_supported, k_min=k_min)
    return tr.translate(decision, io_rate_errors=io_rate_errors).to_dict()


# ---- strictly read-only SQLite access & 24h shadow replay -------------------------------------------------------

def open_ledger_ro(db_path: Path | str, timeout: float = 5.0) -> sqlite3.Connection:
    """Open ``guardian.sqlite3`` strictly read-only via ``?mode=ro`` URI + ``PRAGMA query_only = ON``."""
    p = Path(db_path).resolve()
    uri = p.as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=timeout)
    conn.execute("PRAGMA query_only = ON")
    return conn


def _modified_bucket(mg: float) -> str:
    if mg < 0.5:
        return "<0.5"
    if mg < 1.0:
        return "0.5-1.0"
    if mg < 2.0:
        return "1.0-2.0"
    if mg < 4.0:
        return "2.0-4.0"
    return ">=4.0"


def _utc_iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat()


def run_shadow_replay(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    shadow_hours: float = 24.0,
    ncpu: int = 16,
    max_running: int = 8,
    config: Optional[MRConfig] = None,
    io_rate_supported: bool = False,
) -> Dict[str, Any]:
    """Stream the last ``shadow_hours`` of ``samples`` strictly ``?mode=ro`` and compare live Policy/7 vs MR-Headway.

    Privacy: records aggregate counters, numerics, and image basenames only (no command lines,
    no window titles, no paths, no secret files).
    """
    p = Path(db_path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"ledger not found: {p}")
    hours = float(shadow_hours)
    if not math.isfinite(hours) or hours <= 0:
        raise ValueError(f"shadow_hours must be positive finite, got {shadow_hours!r}")

    conn = open_ledger_ro(p, timeout=5.0)
    try:
        row_bounds = conn.execute("SELECT COUNT(*), MIN(t), MAX(t) FROM samples").fetchone()
        total_live_table = int(row_bounds[0] or 0)
        max_t = num(row_bounds[2])
        if total_live_table == 0 or max_t is None:
            return {
                "adapter_version": ADAPTER_VERSION,
                "controller_version": _ms.VERSION,
                "db_basename": p.name,
                "read_only_mode": "?mode=ro",
                "shadow_hours": hours,
                "rows_replayed": 0,
                "total_table_rows": total_live_table,
                "note": "samples table empty",
            }
        cutoff_t = max_t - hours * 3600.0
        wall_now = time.time()

        # Decisions table summary (kind counts only — never raw reasons/paths/targets).
        decision_kinds: collections.Counter = collections.Counter()
        decision_errors: collections.Counter = collections.Counter()
        try:
            for kind, err in conn.execute("SELECT kind, error FROM decisions WHERE t >= ? AND t <= ?", (cutoff_t, max_t)):
                k = str(kind or "unknown")
                decision_kinds[k] += 1
                if err:
                    decision_errors[k] += 1
        except sqlite3.OperationalError:
            pass

        ctrl = MRHeadwayController(config=config or MRConfig(), max_running=max_running, pool_priority="below_normal")
        translator = ActuatorTranslator(io_rate_supported=io_rate_supported)

        modes: collections.Counter = collections.Counter()
        reported_exp: collections.Counter = collections.Counter()
        fg_probe_exp: collections.Counter = collections.Counter()
        fg_basenames: collections.Counter = collections.Counter()
        disk_levels: collections.Counter = collections.Counter()
        disk_rungs: collections.Counter = collections.Counter()
        mod_buckets: collections.Counter = collections.Counter()
        mod_stall_by_bucket: collections.Counter = collections.Counter()
        shadow_events: collections.Counter = collections.Counter()
        shadow_fallback_notes: List[Dict[str, Any]] = []
        rclass_ticks: collections.Counter = collections.Counter()

        rows_n = 0
        t_first = None
        t_last = None
        prev_t = None
        total_dt = 0.0

        # Policy/7 live stats
        live_cap_lt_95 = 0
        live_cap_le_50 = 0
        live_cap_le_20 = 0
        live_cap_sum = 0.0
        live_cap_n = 0
        live_disk_rows = 0
        live_disk_rung_zero = 0
        live_disk_rung_gt_zero = 0
        live_disk_stall_share_ge_05 = 0
        live_disk_note_rows = 0
        physical_key_present = 0
        physical_complete_present = 0
        io_scope_present = 0
        disk_episode_rows = 0
        disk_override_fg_ok = 0

        # Modified list stats
        mod_samples = 0
        mod_ge_06 = 0
        mod_ge_22 = 0
        mod_max = 0.0

        # Apps anomalies
        apps_gt_16_rows = 0
        apps_cores_gt_ncpu_rows = 0
        apps_max_count = 0
        apps_max_raw_cores = 0.0

        # Cap starvation & false-cut comparisons
        cap_starv_live_idle2_ticks = 0
        cap_starv_live_idle4_ticks = 0
        cap_starv_idle2_core_h = 0.0
        cap_starv_idle4_core_h = 0.0
        cap_starv_avoided_idle2_ticks = 0
        cap_starv_avoided_idle4_ticks = 0
        false_cut_live_ticks = 0
        false_cut_avoided_ticks = 0
        outside_dominated_cut_live = 0
        outside_dominated_cut_avoided = 0

        # Shadow controller counters
        shadow_cap_none_ticks = 0
        shadow_cap_set_ticks = 0
        shadow_admit_closed_ticks = 0
        shadow_reflex_cpu_ticks = 0
        shadow_reflex_io_ticks = 0
        shadow_reflex_mem_ticks = 0
        shadow_flush_watch_ticks = 0        # h_flush < 0.5
        shadow_flush_reflex_ticks = 0       # h_flush < 0.15
        shadow_io_watch_ticks = 0           # h_io < 0.5
        shadow_io_reflex_ticks = 0          # h_io < 0.15
        shadow_early_warn_rung0_ticks = 0   # h_flush < 0.5 or h_io_eff < 0.5 while live disk.rung == 0
        shadow_k_io_sum = 0
        shadow_k_io_min = None
        shadow_k_io_max = None

        # Disk stall transition lead-warning audit (preceding 20 s window)
        recent_warn_ts: collections.deque = collections.deque()
        stall_episodes = 0
        stall_episodes_with_lead_warn = 0
        stall_lead_s: List[float] = []
        in_stall = False

        sql = (
            f"SELECT {', '.join(COLUMNS)}, extra FROM samples "
            "WHERE t >= ? AND t <= ? ORDER BY t ASC"
        )
        cur = conn.execute(sql, (cutoff_t, max_t))
        for raw_row in cur:
            t_val = num(raw_row[0])
            if t_val is None:
                continue
            if prev_t is not None and t_val <= prev_t:
                continue  # skip duplicate timestamps
            dt = 1.0 if prev_t is None else clamp(t_val - prev_t, 0.2, 5.0)
            prev_t = t_val
            if t_first is None:
                t_first = t_val
            t_last = t_val
            rows_n += 1
            total_dt += dt

            mode = str(raw_row[1] or "UNKNOWN")
            modes[mode] += 1
            cap_pct = num(raw_row[2])
            cpu_busy = num(raw_row[3])
            pool_cores = _nonneg(raw_row[4]) or 0.0
            avail_gib = _nonneg(raw_row[5])
            commit_gib = num(raw_row[6])
            exp_str = raw_row[7]
            probe = _parse_json_safe(raw_row[8], None)
            sessions = _parse_json_safe(raw_row[9], {})
            apps = _parse_json_safe(raw_row[10], [])
            extra = _parse_json_safe(raw_row[11], {})
            if not isinstance(extra, dict):
                extra = {}

            rep_lv, rep_kd = _parse_experience(exp_str)
            reported_exp[f"{rep_lv or '-'}/{rep_kd or '-'}"] += 1

            fg_mode_lv, _ = _parse_experience(extra.get("foreground_experience"))
            if "disk_episode" in extra:
                disk_episode_rows += 1
                fg_lv = fg_mode_lv or (rep_lv if rep_kd == "probe" else None)
            else:
                fg_lv = rep_lv if rep_kd == "probe" else None
            fg_probe_exp[fg_lv or "-"] += 1
            fg_ok = (fg_lv in (None, "ok"))
            if "disk_episode" in extra and fg_lv == "ok" and rep_lv in ("degraded", "severe"):
                disk_override_fg_ok += 1

            fg_obj = extra.get("foreground")
            if isinstance(fg_obj, dict):
                bname = _basename_only(fg_obj.get("exe"))
                if bname:
                    fg_basenames[bname] += 1

            # Apps anomaly check
            app_stat = apps_anomaly_check(apps, ncpu=ncpu)
            if app_stat["entries_gt_ncpu"]:
                apps_gt_16_rows += 1
            if app_stat["cores_gt_ncpu"]:
                apps_cores_gt_ncpu_rows += 1
            if app_stat["count"] > apps_max_count:
                apps_max_count = app_stat["count"]
            if app_stat["raw_cores"] > apps_max_raw_cores:
                apps_max_raw_cores = app_stat["raw_cores"]

            # Disk reading audit
            disk_raw = extra.get("disk")
            dk = pick_disk_metrics(disk_raw)
            is_disk_row = isinstance(disk_raw, dict)
            is_disk_stall = False
            if is_disk_row:
                live_disk_rows += 1
                if dk["has_physical"]:
                    physical_key_present += 1
                if dk["physical_complete"] is not None:
                    physical_complete_present += 1
                if dk["has_io_scope"]:
                    io_scope_present += 1
                if dk["rung"] == 0:
                    live_disk_rung_zero += 1
                elif dk["rung"] is not None and dk["rung"] > 0:
                    live_disk_rung_gt_zero += 1
                disk_rungs[str(dk["rung"])] += 1
                lv_str = dk["level"] or "unknown"
                disk_levels[lv_str] += 1
                is_disk_stall = lv_str in ("warn", "degraded", "severe")
                if is_disk_stall and dk["share"] is not None and dk["share"] >= 0.5:
                    live_disk_stall_share_ge_05 += 1
                if disk_raw.get("note"):
                    live_disk_note_rows += 1
                mg = dk["modified_gib"]
                if mg is not None:
                    mod_samples += 1
                    bkt = _modified_bucket(mg)
                    mod_buckets[bkt] += 1
                    if is_disk_stall:
                        mod_stall_by_bucket[bkt] += 1
                    if mg >= 0.6:
                        mod_ge_06 += 1
                    if mg >= 2.2:
                        mod_ge_22 += 1
                    if mg > mod_max:
                        mod_max = mg

            # Live cap stats
            if cap_pct is not None:
                live_cap_n += 1
                live_cap_sum += cap_pct
                if cap_pct < 95.0:
                    live_cap_lt_95 += 1
                if cap_pct <= 50.0:
                    live_cap_le_50 += 1
                if cap_pct <= 20.0:
                    live_cap_le_20 += 1

            # Build MultiResSample + active AgentTasks (strictly observed numerics)
            sample = readings_to_sample(
                t=t_val,
                dt=dt,
                ncpu=ncpu,
                machine_cpus=ncpu,
                cpu_busy=cpu_busy,
                pool_cores=pool_cores,
                avail_ram_gib=avail_gib,
                commit_headroom_gib=commit_gib,
                commit_fall_gib_per_min=extra.get("commit_fall"),
                probe=probe,
                disk_reading=disk_raw,
                foreground=fg_obj,
            )

            running: List[AgentTask] = []
            if isinstance(sessions, dict):
                for sk, sv in sessions.items():
                    usage = None
                    if isinstance(sv, (list, tuple)) and sv:
                        usage = _nonneg(sv[0])
                    elif isinstance(sv, dict):
                        usage = _nonneg(sv.get("usage", sv.get("cpu_cores")))
                    if usage is not None and usage > 0.05:
                        tk = session_to_task(sk, sv, now=t_val)
                        running.append(tk)
                        rclass_ticks[tk.rclass] += 1

            dec = ctrl.step(sample, running, [])
            plan = translator.translate(dec)
            for ev in dec.events:
                shadow_events[ev.get("kind", "unknown")] += 1
            for n in plan.notes:
                if n.get("code") == "IO_RATE_UNSUPPORTED_FALLBACK" and len(shadow_fallback_notes) < 8:
                    shadow_fallback_notes.append(n)

            if dec.pool_cap_pct is None:
                shadow_cap_none_ticks += 1
            else:
                shadow_cap_set_ticks += 1
            if not dec.admission_open:
                shadow_admit_closed_ticks += 1

            has_cpu_brake = any(a.cpu_cap_pct is not None for a in dec.actions.values())
            has_io_brake = any(a.io_priority == "very_low" or a.io_rate_mib_s is not None for a in dec.actions.values())
            has_mem_brake = any(a.paused and "mem" in a.reason for a in dec.actions.values())
            if has_cpu_brake:
                shadow_reflex_cpu_ticks += 1
            if has_io_brake:
                shadow_reflex_io_ticks += 1
            if has_mem_brake:
                shadow_reflex_mem_ticks += 1

            h_flush = num(dec.scores.get("h_flush"))
            h_io = num(dec.scores.get("h_io"))
            h_io_eff = num(dec.scores.get("h_io_eff"))
            if h_flush is not None and h_flush < 0.5:
                shadow_flush_watch_ticks += 1
            if h_flush is not None and h_flush < 0.15:
                shadow_flush_reflex_ticks += 1
            if h_io is not None and h_io < 0.5:
                shadow_io_watch_ticks += 1
            if h_io is not None and h_io < 0.15:
                shadow_io_reflex_ticks += 1
            is_shadow_warn = ((h_flush is not None and h_flush < 0.5)
                              or (h_io_eff is not None and h_io_eff < 0.5))
            if is_shadow_warn and is_disk_row and dk["rung"] == 0:
                shadow_early_warn_rung0_ticks += 1

            # Stall lead-warning tracker (20 s lookback).
            while recent_warn_ts and t_val - recent_warn_ts[0] > 20.0:
                recent_warn_ts.popleft()
            if is_disk_stall and not in_stall:
                stall_episodes += 1
                if recent_warn_ts:
                    stall_episodes_with_lead_warn += 1
                    stall_lead_s.append(round(t_val - recent_warn_ts[-1], 2))
            in_stall = is_disk_stall
            if is_shadow_warn and not is_disk_stall:
                recent_warn_ts.append(t_val)

            k_io_now = int(dec.limits.get("K_io", 0))
            shadow_k_io_sum += k_io_now
            shadow_k_io_min = k_io_now if shadow_k_io_min is None else min(shadow_k_io_min, k_io_now)
            shadow_k_io_max = k_io_now if shadow_k_io_max is None else max(shadow_k_io_max, k_io_now)

            # Cap starvation comparison (aligned with REPORT.md §2.2).
            if cap_pct is not None and cap_pct < 95.0 and fg_ok and cpu_busy is not None:
                cap_cores = ncpu * (cap_pct / 100.0)
                idle_cores = max(0.0, ncpu * (1.0 - clamp(cpu_busy, 0.0, 1.0)))
                pool_at_cap = pool_cores >= 0.8 * cap_cores
                if pool_at_cap and idle_cores >= 2.0:
                    cap_starv_live_idle2_ticks += 1
                    cap_starv_idle2_core_h += idle_cores * dt / 3600.0
                    if dec.pool_cap_pct is None and dec.admission_open and not has_cpu_brake:
                        cap_starv_avoided_idle2_ticks += 1
                if pool_at_cap and idle_cores >= 4.0:
                    cap_starv_live_idle4_ticks += 1
                    cap_starv_idle4_core_h += idle_cores * dt / 3600.0
                    if dec.pool_cap_pct is None and dec.admission_open and not has_cpu_brake:
                        cap_starv_avoided_idle4_ticks += 1

                # False-cut check: live Policy/7 held cap < 95% while fg==ok and pool was NOT dominant contributor.
                busy_cores = ncpu * clamp(cpu_busy, 0.0, 1.0)
                low_pool_share = (pool_cores < 0.5) or (busy_cores > 0.0 and pool_cores < 0.5 * busy_cores)
                if low_pool_share:
                    false_cut_live_ticks += 1
                    if dec.pool_cap_pct is None and not has_cpu_brake:
                        false_cut_avoided_ticks += 1
                if low_pool_share and isinstance(extra.get("outside"), dict) and extra["outside"]:
                    outside_dominated_cut_live += 1
                    if dec.pool_cap_pct is None and not has_cpu_brake:
                        outside_dominated_cut_avoided += 1
    finally:
        conn.close()

    mod_rates = {
        bkt: {
            "rows": int(cnt),
            "stall_rows": int(mod_stall_by_bucket[bkt]),
            "stall_pct": round(100.0 * mod_stall_by_bucket[bkt] / cnt, 2) if cnt else 0.0,
        }
        for bkt, cnt in sorted(mod_buckets.items())
    }
    avg_lead_s = round(sum(stall_lead_s) / len(stall_lead_s), 2) if stall_lead_s else None

    return {
        "adapter_version": ADAPTER_VERSION,
        "controller_version": str(getattr(ctrl, "version", _ms.VERSION)),
        "db_basename": p.name,
        "read_only_mode": "?mode=ro",
        "shadow_hours_requested": hours,
        "window": {
            "t_first": t_first,
            "t_last": t_last,
            "t_first_utc": _utc_iso(t_first),
            "t_last_utc": _utc_iso(t_last),
            "span_s": round(t_last - t_first, 2) if (t_first is not None and t_last is not None) else 0.0,
            "effective_dt_sum_s": round(total_dt, 2),
            "wall_lag_s": round(wall_now - max_t, 2),
        },
        "total_table_rows": total_live_table,
        "rows_replayed": rows_n,
        "ncpu": ncpu,
        "modes": dict(modes),
        "reported_experience": dict(reported_exp),
        "foreground_probe_experience": dict(fg_probe_exp),
        "disk_episode_rows": disk_episode_rows,
        "disk_override_while_fg_ok": disk_override_fg_ok,
        "disk_stall_levels_counted": ["warn", "degraded", "severe"],
        "live_policy7": {
            "cap_samples": live_cap_n,
            "cap_mean_pct": round(live_cap_sum / live_cap_n, 2) if live_cap_n else None,
            "cap_lt_95_ticks": live_cap_lt_95,
            "cap_lt_95_pct": round(100.0 * live_cap_lt_95 / live_cap_n, 2) if live_cap_n else 0.0,
            "cap_le_50_ticks": live_cap_le_50,
            "cap_le_20_ticks": live_cap_le_20,
            "disk_rows": live_disk_rows,
            "disk_rung_0_ticks": live_disk_rung_zero,
            "disk_rung_gt_0_ticks": live_disk_rung_gt_zero,
            "disk_rung_counts": dict(disk_rungs),
            "disk_levels": dict(disk_levels),
            "disk_stall_share_ge_05_ticks": live_disk_stall_share_ge_05,
            "disk_note_rows": live_disk_note_rows,
            "physical_key_present_rows": physical_key_present,
            "physical_complete_present_rows": physical_complete_present,
            "io_scope_present_rows": io_scope_present,
            "decisions_by_kind": dict(decision_kinds),
            "decision_errors_by_kind": dict(decision_errors),
        },
        "modified_gib_analysis": {
            "samples_with_modified_gib": mod_samples,
            "ge_0_6_gib_rows": mod_ge_06,
            "ge_2_2_gib_rows": mod_ge_22,
            "max_gib": round(mod_max, 3),
            "buckets": mod_rates,
        },
        "apps_anomalies": {
            "rows_entries_gt_ncpu": apps_gt_16_rows,
            "rows_cores_gt_ncpu": apps_cores_gt_ncpu_rows,
            "max_entry_count": apps_max_count,
            "max_raw_cores": round(apps_max_raw_cores, 2),
        },
        "comparison_live_vs_mr_headway": {
            "cap_starvation_live_idle2_ticks": cap_starv_live_idle2_ticks,
            "cap_starvation_avoided_idle2_ticks": cap_starv_avoided_idle2_ticks,
            "cap_starvation_idle2_core_h": round(cap_starv_idle2_core_h, 3),
            "cap_starvation_live_idle4_ticks": cap_starv_live_idle4_ticks,
            "cap_starvation_avoided_idle4_ticks": cap_starv_avoided_idle4_ticks,
            "cap_starvation_idle4_core_h": round(cap_starv_idle4_core_h, 3),
            "false_cut_live_ticks": false_cut_live_ticks,
            "false_cut_avoided_ticks": false_cut_avoided_ticks,
            "outside_dominated_cut_live_ticks": outside_dominated_cut_live,
            "outside_dominated_cut_avoided_ticks": outside_dominated_cut_avoided,
            "disk_stall_episodes": stall_episodes,
            "disk_stall_episodes_with_20s_lead_warn": stall_episodes_with_lead_warn,
            "avg_lead_warn_before_stall_s": avg_lead_s,
            "shadow_early_warn_while_rung0_ticks": shadow_early_warn_rung0_ticks,
        },
        "mr_headway_shadow": {
            "pool_cap_none_ticks": shadow_cap_none_ticks,
            "pool_cap_set_ticks": shadow_cap_set_ticks,
            "admission_closed_ticks": shadow_admit_closed_ticks,
            "reflex_cpu_ticks": shadow_reflex_cpu_ticks,
            "reflex_io_ticks": shadow_reflex_io_ticks,
            "reflex_mem_ticks": shadow_reflex_mem_ticks,
            "flush_watch_ticks": shadow_flush_watch_ticks,
            "flush_reflex_ticks": shadow_flush_reflex_ticks,
            "io_watch_ticks": shadow_io_watch_ticks,
            "io_reflex_ticks": shadow_io_reflex_ticks,
            "k_io_mean": round(shadow_k_io_sum / rows_n, 3) if rows_n else None,
            "k_io_min": shadow_k_io_min,
            "k_io_max": shadow_k_io_max,
            "events_by_kind": dict(shadow_events),
            "inferred_rclass_session_ticks": dict(rclass_ticks),
            "io_rate_supported_flag": bool(io_rate_supported),
            "fallback_notes_sample": shadow_fallback_notes,
            "fallback_events": translator.fallback_events,
            "fallback_suppressed_repeats": translator.suppressed_repeats,
        },
        "top_foreground_basenames": dict(fg_basenames.most_common(10)),
        "limitations": [
            "Open-loop read-only replay: historical CPU/RAM/disk traces do not react to shadow decisions.",
            "samples.sessions records [usage_cores, cap_cores] only; per-session RAM GiB and I/O MiB/s are absent.",
            "mem_touch_p95_ms and hard_faults_s are not stored in samples; DDR5/fault channels see None.",
            "foreground cold-read latency is proxied by device read_ms on recorded disk rows only (idle disks omit extra.disk).",
            "NtSetInformationJobObject(IoRateControl) fallback mode simulated with io_rate_supported=False (0xC00000BB safe).",
        ],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="MR-Headway daemon telemetry adapter and read-only shadow replay.")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to guardian.sqlite3 (opened strictly ?mode=ro)")
    ap.add_argument("--shadow-hours", type=float, default=24.0, help="Hours backwards from MAX(t) to replay")
    ap.add_argument("--ncpu", type=int, default=16, help="Logical CPU count for the host")
    ap.add_argument("--max-running", type=int, default=8, help="Shadow controller max_running bound")
    ap.add_argument("--out", required=True, help="Output JSON report path")
    args = ap.parse_args(argv)

    report = run_shadow_replay(
        db_path=args.db,
        shadow_hours=args.shadow_hours,
        ncpu=args.ncpu,
        max_running=args.max_running,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "out": str(out_path),
        "controller_version": report.get("controller_version"),
        "rows_replayed": report["rows_replayed"],
        "disk_rows": report.get("live_policy7", {}).get("disk_rows", 0),
        "disk_rung_0": report.get("live_policy7", {}).get("disk_rung_0_ticks", 0),
        "physical_present": report.get("live_policy7", {}).get("physical_key_present_rows", 0),
        "cap_starv_avoided_idle2": report.get("comparison_live_vs_mr_headway", {}).get("cap_starvation_avoided_idle2_ticks", 0),
        "false_cut_avoided": report.get("comparison_live_vs_mr_headway", {}).get("false_cut_avoided_ticks", 0),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
