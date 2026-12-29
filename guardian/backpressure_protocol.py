"""Pure, deterministic cooperative backpressure protocol translator and formatter.

Translates MR-Headway ``Decision``, ``ActuatorPlan``, ``ABSActuator`` / ``abs_stats``,
or live Guardian ``/api/state`` (``Guardian.state()``) snapshots into a compact
6-field cooperative backpressure JSON signal for CLI, Hook, and MCP consumers.

Pure module:
  * ZERO Win32 calls.
  * ZERO ``ctypes``, ``winreg``, ``msvcrt``, ``subprocess``, ``winjob``, or ``ledger`` imports.
  * ZERO SQLite writes and ZERO writes to ``~/.resource-sentinel`` or Guardian state.

Attribution (keep this paragraph when editing):
  * Core cooperative backpressure, car-following, and per-resource buffer concepts belong to Stan.
  * This prototype translator, trial thresholds, and CLI/Hook/MCP wrappers were implemented by an
    AI agent (Antigravity swarm, 2026-12-20) pending Stan's review and final opt-in.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple

PROTOCOL_VERSION = "guardian-backpressure/1"
PRESSURE_CHANNELS: Tuple[str, ...] = ("none", "cpu", "mem", "io", "flush", "stale")
BACKOFF_STRATEGIES: Tuple[str, ...] = ("none", "pace", "exponential", "hold")

_TIE_ORDER: Tuple[str, ...] = ("mem", "flush", "io", "cpu")
_LIGHT_CLASSES = frozenset(("cpu_light", "light"))


# ---- numeric & extraction helpers ------------------------------------------------------------------------------

def _num(value: Any) -> Optional[float]:
    """Return a finite float or None (bool, NaN, Inf, non-numeric -> None)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        f = float(value)
    except (OverflowError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    if not math.isfinite(value):
        return lo
    return lo if value < lo else hi if value > hi else value


def _coerce_max_workers(value: Any, default: int = 6) -> int:
    """Coerce caller worker ceiling safely; invalid, bool, non-finite, or negative inputs fall back to default."""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value if value >= 0 else default
    if isinstance(value, float):
        if not math.isfinite(value):
            return default
        iv = int(value)
        return iv if iv >= 0 else default
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return default
        try:
            iv = int(s)
            return iv if iv >= 0 else default
        except ValueError:
            try:
                f = float(s)
                if not math.isfinite(f):
                    return default
                iv = int(f)
                return iv if iv >= 0 else default
            except ValueError:
                return default
    return default


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _map_experience(level: Any, *, ok_val: float = 0.85, warn_val: float = 0.40,
                    degraded_val: float = 0.35, severe_val: float = 0.10) -> float:
    if not isinstance(level, str):
        return ok_val
    lv = level.strip().lower()
    if lv in ("", "ok", "none", "healthy"):
        return ok_val
    if lv == "warn":
        return warn_val
    if lv == "degraded":
        return degraded_val
    if lv == "severe":
        return severe_val
    return ok_val


def _map_mem_rung(rung: Optional[float]) -> float:
    if rung is None or rung <= 0:
        return 1.0
    if rung < 2:
        return 0.35
    return 0.10


def _map_disk_rung(rung: Optional[float]) -> float:
    if rung is None or rung <= 0:
        return 1.0
    if rung < 2:
        return 0.40
    if rung < 3:
        return 0.20
    return 0.05


def _is_session_paused(sess: Any) -> bool:
    if not isinstance(sess, dict):
        return False
    return bool(
        sess.get("paused")
        or sess.get("provider_paused")
        or sess.get("memory_paused")
        or sess.get("disk_paused")
    )


def _is_daemon_state_paused(state: Dict[str, Any]) -> bool:
    mem = state.get("memory") if isinstance(state.get("memory"), dict) else {}
    disk = state.get("disk") if isinstance(state.get("disk"), dict) else {}
    if bool(mem.get("paused")) or bool(disk.get("paused")):
        return True
    providers = state.get("providers")
    if isinstance(providers, list):
        for p in providers:
            if isinstance(p, dict) and bool(p.get("paused")):
                return True
    sessions = state.get("sessions")
    if isinstance(sessions, list) and sessions:
        active = [
            s for s in sessions
            if isinstance(s, dict) and (
                (_num(s.get("runs")) or 0.0) > 0.0
                or (_num(s.get("usage")) or 0.0) > 0.0
                or (_num(s.get("live_runs")) or 0.0) > 0.0
            )
        ]
        target = active if active else [s for s in sessions if isinstance(s, dict)]
        if target and all(_is_session_paused(s) for s in target):
            return True
    return False


# ---- public signal dataclass -----------------------------------------------------------------------------------

@dataclass(frozen=True)
class BackpressureSignal:
    """Compact 6-field cooperative backpressure signal."""

    pressure_channel: str
    headroom: float
    recommended_workers: int
    abs_active: bool
    backoff_hint: Dict[str, Any]
    do_not_retry_reason: Optional[str]

    def to_dict(self, include_meta: bool = False) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "pressure_channel": self.pressure_channel,
            "headroom": self.headroom,
            "recommended_workers": self.recommended_workers,
            "abs_active": self.abs_active,
            "backoff_hint": dict(self.backoff_hint),
            "do_not_retry_reason": self.do_not_retry_reason,
        }
        if include_meta:
            out["protocol_version"] = PROTOCOL_VERSION
        return out

    def to_json(self, compact: bool = True, include_meta: bool = False) -> str:
        payload = self.to_dict(include_meta=include_meta)
        if compact:
            return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        return json.dumps(payload, indent=2, ensure_ascii=False)


# ---- core translator -------------------------------------------------------------------------------------------

def _detect_abs_active(
    *,
    actions: Dict[str, Any],
    plan: Optional[Any],
    abs_actuator: Optional[Any],
    abs_stats: Optional[Dict[str, Any]],
    pressure_channel: str,
) -> bool:
    # 1. Live ABSActuator instance via frozen public is_modulating(tid)
    if abs_actuator is not None and callable(getattr(abs_actuator, "is_modulating", None)):
        candidate_ids = list(actions.keys())
        if not candidate_ids and plan is not None:
            cmds = _get(plan, "commands")
            if isinstance(cmds, list):
                for cmd in cmds:
                    if isinstance(cmd, dict):
                        tgt = cmd.get("target")
                        if isinstance(tgt, str) and tgt not in ("AllAgents", "io_gate"):
                            candidate_ids.append(tgt)
        for tid in candidate_ids:
            try:
                if bool(abs_actuator.is_modulating(tid)):
                    return True
            except Exception:
                pass

    # 2. abs_stats snapshot
    if isinstance(abs_stats, dict):
        if abs_stats.get("abs_active") is True:
            return True
        modulated = abs_stats.get("modulated_tasks")
        if modulated:
            return True
        min_duty = _num(abs_stats.get("min_duty"))
        if min_duty is not None and min_duty < 1.0:
            return True
        avg_duty = _num(abs_stats.get("avg_duty"))
        if avg_duty is not None and avg_duty < 1.0:
            return True
        duties = abs_stats.get("duties")
        if isinstance(duties, dict):
            for dv in duties.values():
                df = _num(dv)
                if df is not None and df < 1.0:
                    return True

    # 3. ActuatorPlan 0xC00000BB fallback on I/O or flush pressure
    k_io_fallback = bool(_get(plan, "k_io_fallback_active", False)) if plan is not None else False
    if k_io_fallback and pressure_channel in ("io", "flush"):
        return True

    return False


def _extract_daemon_state_metrics(state: Dict[str, Any]) -> Dict[str, Any]:
    adm = state.get("admission") if isinstance(state.get("admission"), dict) else {}
    admission_open = bool(adm.get("open", True)) and not bool(adm.get("hold", False))
    paused = _is_daemon_state_paused(state)

    avail = _num(state.get("available_gib"))
    commit = _num(state.get("commit_headroom_gib"))
    cpu_busy = _num(state.get("cpu_busy"))
    stale = (avail is None) and (commit is None) and (cpu_busy is None)

    # h_cpu
    exp_obj = state.get("experience") if isinstance(state.get("experience"), dict) else {}
    level_raw = exp_obj.get("level")
    cap_raw = _num(state.get("cap"))
    cap_eff = 100.0 if cap_raw is None else _clamp(cap_raw, 0.0, 100.0)
    if level_raw is None or (isinstance(level_raw, str) and level_raw.strip().lower() in ("", "ok", "none", "healthy")):
        h_cpu = min(1.0, cap_eff / 100.0) if cap_eff < 95.0 else 1.0
    else:
        h_cpu = _map_experience(level_raw, ok_val=1.0, warn_val=0.45, degraded_val=0.30, severe_val=0.10)
    probe = exp_obj.get("probe")
    if isinstance(probe, dict):
        lag_p95 = _num(probe.get("lag_p95_ms"))
        if lag_p95 is not None:
            h_cpu = min(h_cpu, 1.0 - _clamp(max(0.0, lag_p95) / 25.0, 0.0, 0.9))

    # h_mem
    mem_obj = state.get("memory") if isinstance(state.get("memory"), dict) else {}
    mem_cands = [1.0]
    if avail is not None:
        mem_cands.append(_clamp((avail - 6.0) / 4.0, 0.0, 1.0))
    if commit is not None:
        mem_cands.append(_clamp((commit - 12.0) / 8.0, 0.0, 1.0))
    reserve_engaged = bool(mem_obj.get("reserve_engaged"))
    if reserve_engaged:
        mem_cands.append(0.20)
    mem_rung = _num(mem_obj.get("rung"))
    if mem_rung is not None:
        mem_cands.append(_map_mem_rung(mem_rung))
    h_mem = min(mem_cands)

    # h_io
    disk_obj = state.get("disk") if isinstance(state.get("disk"), dict) else {}
    h_io_exp = _map_experience(disk_obj.get("experience"), ok_val=0.85, warn_val=0.40,
                               degraded_val=0.20, severe_val=0.05)
    h_io_lvl = _map_experience(disk_obj.get("level"), ok_val=0.85, warn_val=0.40,
                               degraded_val=0.20, severe_val=0.05)
    h_io = min(h_io_exp, h_io_lvl)
    disk_rung = _num(disk_obj.get("rung"))
    if disk_rung is not None:
        if disk_rung >= 2:
            h_io = min(h_io, 0.15)
        elif disk_rung >= 1:
            h_io = min(h_io, 0.35)

    # h_flush
    mod_gib = _num(disk_obj.get("modified_gib"))
    h_flush = 1.0 - _clamp((mod_gib - 0.6) / 1.6, 0.0, 1.0) if mod_gib is not None else 1.0

    cap_cores = _num(state.get("cap_cores"))
    if state.get("policy_engine") == "mr_headway" and not state.get("shadow_mode"):
        mr_info = state.get("mr_headway") if isinstance(state.get("mr_headway"), dict) else {}
        mr_pool = _num(mr_info.get("pool_cap_cores"))
        if mr_pool is not None:
            cap_cores = mr_pool
    ram_short = (
        reserve_engaged
        or (mem_rung is not None and mem_rung >= 2)
        or (avail is not None and avail < 7.0)
        or (commit is not None and commit < 12.0)
    )
    wake_shield = bool(state.get("wake_shield", False))
    any_pause = paused or bool(mem_obj.get("paused")) or bool(disk_obj.get("paused"))

    return {
        "admission_open": admission_open,
        "paused": paused,
        "any_pause": any_pause,
        "stale": stale,
        "h_cpu": _clamp(h_cpu),
        "h_mem": _clamp(h_mem),
        "h_io": _clamp(h_io),
        "h_flush": _clamp(h_flush),
        "mem_rung": int(mem_rung) if mem_rung is not None else 0,
        "disk_rung": int(disk_rung) if disk_rung is not None else 0,
        "cap_cores": cap_cores,
        "cap_pct": cap_raw,
        "ram_short": ram_short,
        "wake_shield": wake_shield,
    }


def translate_backpressure(
    decision: Optional[Any] = None,
    *,
    plan: Optional[Any] = None,
    abs_actuator: Optional[Any] = None,
    abs_stats: Optional[Dict[str, Any]] = None,
    daemon_state: Optional[Dict[str, Any]] = None,
    rclass: Optional[str] = None,
    max_workers: int = 6,
    open_line: float = 0.50,
    close_line: float = 0.25,
    reflex_line: float = 0.15,
) -> BackpressureSignal:
    """Translate scheduler/daemon state deterministically into a ``BackpressureSignal``."""
    max_w = _coerce_max_workers(max_workers, 6)
    open_l = _clamp(_num(open_line) if _num(open_line) is not None else 0.50, 0.05, 1.0)
    close_l = _clamp(_num(close_line) if _num(close_line) is not None else 0.25, 0.01, open_l)
    reflex_l = _clamp(_num(reflex_line) if _num(reflex_line) is not None else 0.15, 0.0, close_l)
    rc_norm = rclass.strip().lower() if isinstance(rclass, str) and rclass.strip() else None

    state_metrics = _extract_daemon_state_metrics(daemon_state) if isinstance(daemon_state, dict) else None
    state_valid = state_metrics is not None and not state_metrics["stale"]

    actions_raw = _get(decision, "actions") if decision is not None else None
    actions: Dict[str, Any] = dict(actions_raw) if isinstance(actions_raw, dict) else {}

    # Completely missing telemetry -> stale
    if decision is None and state_metrics is None:
        abs_act = _detect_abs_active(
            actions=actions, plan=plan, abs_actuator=abs_actuator,
            abs_stats=abs_stats, pressure_channel="stale",
        )
        return BackpressureSignal(
            pressure_channel="stale",
            headroom=0.0,
            recommended_workers=0,
            abs_active=abs_act,
            backoff_hint={"strategy": "hold", "wait_s": 10.0},
            do_not_retry_reason="stale_telemetry",
        )

    # Extract decision fields when decision is present
    if decision is not None:
        scores_raw = _get(decision, "scores")
        scores: Dict[str, Any] = dict(scores_raw) if isinstance(scores_raw, dict) else {}
        limits_raw = _get(decision, "limits")
        limits: Dict[str, Any] = dict(limits_raw) if isinstance(limits_raw, dict) else {}
        notes_raw = _get(decision, "notes")
        notes = [str(n) for n in notes_raw] if isinstance(notes_raw, (list, tuple)) else []

        dec_adm_open = bool(_get(decision, "admission_open", True))
        plan_adm_open = bool(_get(plan, "admission_open", True)) if plan is not None else True
        state_adm_open = state_metrics["admission_open"] if state_metrics is not None else True
        admission_open = dec_adm_open and plan_adm_open and state_adm_open

        action_paused_flags = [bool(_get(a, "paused", False)) for a in actions.values()]
        any_action_paused = any(action_paused_flags)
        all_actions_paused = bool(action_paused_flags) and all(action_paused_flags)
        non_reflex_all_paused = all_actions_paused and any(
            bool(_get(a, "paused", False))
            and not str(_get(a, "reason", "")).strip().lower().startswith("reflex")
            for a in actions.values()
        )
        any_trim = any(bool(_get(a, "trim", False)) for a in actions.values())
        any_mem_pause_no_trim = any(
            bool(_get(a, "paused", False))
            and not bool(_get(a, "trim", False))
            and "mem" in str(_get(a, "reason", "")).lower()
            for a in actions.values()
        )

        explicit_paused = _get(decision, "paused", None)
        paused = (
            bool(explicit_paused)
            if explicit_paused is not None
            else (non_reflex_all_paused or (state_metrics["paused"] if state_metrics is not None else False))
        )
        any_pause_active = paused or any_action_paused or (state_metrics["any_pause"] if state_metrics is not None else False)

        # Check stale in Decision
        notes_text = " ".join(notes).lower()
        explicit_stale = bool(_get(decision, "stale", False))
        note_stale = ("stale" in notes_text) or ("telemetry missing" in notes_text)
        has_mr_scores = any(_num(scores.get(k)) is not None for k in ("h_cpu", "h_mem", "h_io", "h_io_eff", "h_flush"))
        has_partial_scores = any(k in scores for k in ("experience", "disk_experience"))
        has_partial_limits = any(
            _num(limits.get(k)) is not None
            for k in ("mem_rung", "disk_rung", "cap_pct", "K_io", "K_io_read", "K_write", "K_mem")
        )
        decision_has_telemetry = has_mr_scores or has_partial_scores or has_partial_limits
        stale = explicit_stale or (not admission_open and note_stale) or (
            not decision_has_telemetry and not state_valid
        )

        mem_rung_val = _num(limits.get("mem_rung"))
        disk_rung_val = _num(limits.get("disk_rung"))
        mem_rung = int(mem_rung_val) if mem_rung_val is not None else (state_metrics["mem_rung"] if state_valid else 0)
        disk_rung = int(disk_rung_val) if disk_rung_val is not None else (state_metrics["disk_rung"] if state_valid else 0)

        cap_pct = _num(limits.get("cap_pct"))
        if cap_pct is None:
            cap_pct = _num(_get(decision, "pool_cap_pct"))
        if cap_pct is None and plan is not None:
            cap_pct = _num(_get(plan, "pool_cap_pct"))
        if cap_pct is None and state_valid:
            cap_pct = state_metrics["cap_pct"]

        if has_mr_scores:
            h_cpu = _num(scores.get("h_cpu"))
            h_mem = _num(scores.get("h_mem"))
            h_io = _num(scores.get("h_io"))
            if h_io is None:
                h_io = _num(scores.get("h_io_eff"))
            h_flush = _num(scores.get("h_flush"))

            if h_cpu is None:
                h_cpu = state_metrics["h_cpu"] if state_valid else 1.0
            if h_mem is None:
                h_mem = state_metrics["h_mem"] if state_valid else 1.0
            if h_io is None:
                h_io = state_metrics["h_io"] if state_valid else 1.0
            if h_flush is None:
                h_flush = state_metrics["h_flush"] if state_valid else h_io
            uses_gate_limits = any(_num(limits.get(k)) is not None for k in ("K_io", "K_io_read", "K_write", "K_mem"))
        else:
            # Partial / non-MR Decision mapping (e.g. Policy7Controller / HeadwayV1215Controller)
            h_cpu = _map_experience(scores.get("experience"), ok_val=0.85, warn_val=0.45,
                                    degraded_val=0.35, severe_val=0.10)
            if cap_pct is not None and cap_pct < 100.0:
                h_cpu = h_cpu * _clamp(cap_pct / 100.0, 0.0, 1.0)
            if state_valid and "experience" not in scores:
                h_cpu = state_metrics["h_cpu"]

            h_mem = _map_mem_rung(mem_rung_val)
            if state_valid:
                h_mem = min(h_mem, state_metrics["h_mem"])

            h_io_exp = _map_experience(scores.get("disk_experience"), ok_val=0.85, warn_val=0.40,
                                       degraded_val=0.20, severe_val=0.05)
            h_io_rung = _map_disk_rung(disk_rung_val)
            h_io = min(h_io_exp, h_io_rung)
            if state_valid:
                h_io = min(h_io, state_metrics["h_io"])

            h_flush = state_metrics["h_flush"] if state_valid else h_io
            uses_gate_limits = any(_num(limits.get(k)) is not None for k in ("K_io", "K_io_read", "K_write", "K_mem"))

        h_cpu = _clamp(h_cpu)
        h_mem = _clamp(h_mem)
        h_io = _clamp(h_io)
        h_flush = _clamp(h_flush)

        wake_shield = bool(limits.get("wake_shield", _get(decision, "wake_shield", False)))
        if state_metrics is not None and state_metrics["wake_shield"]:
            wake_shield = True

        ram_short = (
            any_trim
            or mem_rung >= 2
            or (state_metrics["ram_short"] if state_valid else False)
        )
        cap_cores = state_metrics["cap_cores"] if state_valid else None
    else:
        # Pure daemon_state path
        assert state_metrics is not None
        scores = {}
        limits = {}
        admission_open = state_metrics["admission_open"] and (
            bool(_get(plan, "admission_open", True)) if plan is not None else True
        )
        paused = state_metrics["paused"]
        any_pause_active = state_metrics["any_pause"]
        stale = state_metrics["stale"]
        h_cpu = state_metrics["h_cpu"]
        h_mem = state_metrics["h_mem"]
        h_io = state_metrics["h_io"]
        h_flush = state_metrics["h_flush"]
        mem_rung = state_metrics["mem_rung"]
        disk_rung = state_metrics["disk_rung"]
        cap_pct = state_metrics["cap_pct"]
        cap_cores = state_metrics["cap_cores"]
        ram_short = state_metrics["ram_short"]
        wake_shield = state_metrics["wake_shield"]
        any_mem_pause_no_trim = False
        uses_gate_limits = False

    wake_shield_blocked = wake_shield and (rc_norm not in _LIGHT_CLASSES)

    # 1. pressure_channel & headroom
    if stale:
        pressure_channel = "stale"
        headroom = 0.0
    else:
        channels = {"mem": h_mem, "flush": h_flush, "io": h_io, "cpu": h_cpu}
        raw_min = min(channels.values())
        headroom = round(_clamp(raw_min, 0.0, 1.0), 4)
        if all(val >= open_l for val in channels.values()) and admission_open:
            pressure_channel = "none"
        else:
            pressure_channel = min(_TIE_ORDER, key=lambda ch: channels[ch])

    # 2. abs_active
    k_io_fallback_active = bool(_get(plan, "k_io_fallback_active", False)) if plan is not None else False
    abs_active = _detect_abs_active(
        actions=actions,
        plan=plan,
        abs_actuator=abs_actuator,
        abs_stats=abs_stats,
        pressure_channel=pressure_channel,
    )

    # 3. recommended_workers
    if max_w == 0 or stale or not admission_open or paused or wake_shield_blocked or (headroom < reflex_l and any_pause_active):
        recommended_workers = 0
    else:
        k_io_rec = _num(_get(plan, "k_io_recommended")) if plan is not None else None
        k_io = _num(limits.get("K_io"))
        k_io_read = _num(limits.get("K_io_read"))
        k_write = _num(limits.get("K_write"))
        k_mem = _num(limits.get("K_mem"))
        cpu_slots = _num(limits.get("cpu_slots"))

        io_gates = [g for g in (k_io, k_io_read, k_write, k_io_rec) if g is not None]
        mem_gates = [g for g in (k_mem,) if g is not None]
        cpu_gates = [g for g in (cpu_slots,) if g is not None]

        if uses_gate_limits:
            active_gates = []
            if rc_norm in _LIGHT_CLASSES:
                active_gates.extend(cpu_gates)
            elif rc_norm == "cpu_heavy":
                active_gates.extend(cpu_gates)
            elif rc_norm == "io_heavy":
                active_gates.extend(io_gates)
                active_gates.extend(cpu_gates)
            elif rc_norm == "mem_heavy":
                active_gates.extend(mem_gates)
                if pressure_channel in ("io", "flush"):
                    active_gates.extend(io_gates)
                active_gates.extend(cpu_gates)
            else:
                active_gates.extend(io_gates)
                active_gates.extend(mem_gates)
                active_gates.extend(cpu_gates)

            if cap_cores is not None:
                active_gates.append(max(1, int(math.floor(cap_cores))))

            base_cap = min([max_w] + [max(1, int(math.floor(g))) for g in active_gates]) if active_gates else max_w
            base_cap = max(1, min(max_w, base_cap))
            if headroom < open_l:
                scaled = int(math.floor(base_cap * (headroom / max(1e-6, open_l))))
                recommended_workers = max(1, min(max_w, scaled))
            else:
                recommended_workers = base_cap
        else:
            # Partial / Policy7 Decision or daemon_state fallback
            upper = max_w
            if cap_cores is not None:
                upper = min(upper, max(1, int(math.floor(cap_cores))))
            if k_io_rec is not None:
                upper = min(upper, max(1, int(math.floor(k_io_rec))))

            if decision is not None:
                cap_scale = _clamp(cap_pct / 100.0, 0.0, 1.0) if cap_pct is not None else 1.0
                if headroom < open_l:
                    scaled = int(math.floor(upper * headroom * cap_scale))
                    recommended_workers = max(1, min(upper, scaled))
                else:
                    recommended_workers = max(1, min(upper, int(math.floor(upper * cap_scale)) if cap_scale < 1.0 else upper))
            else:
                if headroom < open_l:
                    scaled = int(math.floor(upper * (headroom / max(1e-6, open_l))))
                    recommended_workers = max(1, min(upper, scaled))
                else:
                    recommended_workers = max(1, upper)

    # 4. backoff_hint (strict precedence: hold > exponential > pace > none)
    if stale or (not admission_open) or paused or wake_shield_blocked:
        if stale:
            wait_s = 10.0
        elif paused or not admission_open:
            wait_s = 5.0
        else:
            wait_s = 1.0
        backoff_hint = {"strategy": "hold", "wait_s": wait_s}
    elif (
        headroom < close_l
        or (k_io_fallback_active and headroom < open_l)
        or mem_rung >= 2
        or disk_rung >= 2
    ):
        if headroom < close_l:
            wait_s = round(_clamp(1.0 + 4.0 * max(0.0, 1.0 - headroom / max(1e-6, close_l)), 1.0, 5.0), 3)
        else:
            wait_s = 1.5
        backoff_hint = {"strategy": "exponential", "wait_s": wait_s}
    elif headroom < open_l or abs_active:
        wait_s = round(
            _clamp(0.25 + 0.75 * max(0.0, (open_l - headroom) / max(1e-6, open_l - close_l)), 0.25, 1.0),
            3,
        )
        backoff_hint = {"strategy": "pace", "wait_s": wait_s}
    else:
        backoff_hint = {"strategy": "none", "wait_s": 0.0}

    # 5. do_not_retry_reason
    if recommended_workers >= 1 and backoff_hint["strategy"] in ("none", "pace"):
        do_not_retry_reason: Optional[str] = None
    elif stale:
        do_not_retry_reason = "stale_telemetry"
    elif not admission_open:
        do_not_retry_reason = "admission_closed"
    elif paused:
        do_not_retry_reason = "paused"
    elif wake_shield_blocked:
        do_not_retry_reason = "wake_shield_active"
    elif pressure_channel == "mem":
        if ram_short:
            do_not_retry_reason = "ram_commit_shortage"
        elif abs_active or any_mem_pause_no_trim or (state_metrics is not None and not state_metrics["ram_short"]):
            do_not_retry_reason = "ddr5_bandwidth_saturation"
        else:
            do_not_retry_reason = "ram_commit_shortage"
    elif pressure_channel == "flush":
        do_not_retry_reason = "dirty_flush_backlog"
    elif pressure_channel == "io":
        do_not_retry_reason = "io_saturation"
    elif pressure_channel == "cpu":
        do_not_retry_reason = "cpu_saturation"
    else:
        do_not_retry_reason = "admission_closed"

    return BackpressureSignal(
        pressure_channel=pressure_channel,
        headroom=headroom,
        recommended_workers=recommended_workers,
        abs_active=abs_active,
        backoff_hint=backoff_hint,
        do_not_retry_reason=do_not_retry_reason,
    )


# ---- Hook & MCP wrappers ---------------------------------------------------------------------------------------

def format_hook_context_line(bp: Any) -> str:
    """Format a ``BackpressureSignal`` (or its dict form) into one concise advisory line for agent hooks."""
    if isinstance(bp, BackpressureSignal):
        d = bp.to_dict()
    elif isinstance(bp, dict):
        d = bp
    else:
        return ""
    ch = str(d.get("pressure_channel") or "none")
    hr = _clamp(_num(d.get("headroom")) if _num(d.get("headroom")) is not None else 0.0)
    rec = max(0, int(_num(d.get("recommended_workers")) if _num(d.get("recommended_workers")) is not None else 1))
    abs_on = bool(d.get("abs_active", False))
    bh = d.get("backoff_hint") if isinstance(d.get("backoff_hint"), dict) else {}
    strat = str(bh.get("strategy") or "none")
    wait_s = max(0.0, float(_num(bh.get("wait_s")) or 0.0))
    reason = d.get("do_not_retry_reason")
    if ch == "none" and not abs_on and strat == "none":
        return f"MR-Headway: clear (headroom {hr:.2f}, recommended <= {rec} workers)."
    parts = [f"channel={ch}", f"headroom={hr:.2f}", f"recommended<={rec} workers"]
    if strat != "none":
        parts.append(f"backoff={strat} {wait_s:g}s")
    if abs_on:
        parts.append("ABS=on")
    if reason:
        parts.append(f"reason={reason}")
    directive = "pause heavy launches" if rec == 0 else "keep parallel heavy commands within recommended workers"
    return f"MR-Headway: {', '.join(parts)}; {directive}."


def format_hook_advisory(signal: BackpressureSignal) -> Dict[str, Any]:
    """Wrap ``BackpressureSignal`` for non-blocking PreToolUse / UserPromptSubmit hook advisories."""
    strategy = signal.backoff_hint.get("strategy", "none")
    if signal.recommended_workers == 0 or strategy == "hold":
        decision = "defer"
    elif strategy in ("pace", "exponential"):
        decision = "throttle"
    else:
        decision = "allow"

    reason = signal.do_not_retry_reason or (
        f"throttled:{signal.pressure_channel}" if strategy != "none" else "healthy"
    )
    return {
        "protocol_version": PROTOCOL_VERSION,
        "decision": decision,
        "backpressure": signal.to_dict(),
        "reason": reason,
    }


def format_mcp_resource(signal: BackpressureSignal) -> Dict[str, Any]:
    """Wrap ``BackpressureSignal`` as a read-only MCP resource payload."""
    return {
        "uri": "guardian://backpressure/current",
        "mimeType": "application/json",
        "protocol_version": PROTOCOL_VERSION,
        "data": signal.to_dict(),
        "text": signal.to_json(compact=True),
    }


# ---- read-only CLI ---------------------------------------------------------------------------------------------

def _demo_payload() -> Dict[str, Any]:
    return {
        "decision": {
            "controller": "mr_headway",
            "t": 120.0,
            "admission_open": True,
            "scores": {
                "h_cpu": 0.92,
                "h_mem": 0.84,
                "h_io": 0.42,
                "h_flush": 0.38,
                "h_io_eff": 0.38,
            },
            "limits": {
                "K_io": 3,
                "K_mem": 3,
                "cpu_slots": 16.0,
                "wake_shield": False,
            },
            "actions": {},
        },
        "plan": {
            "k_io_recommended": 2,
            "k_io_fallback_active": True,
            "admission_open": True,
        },
    }


def _translate_payload(
    payload: Any,
    *,
    rclass: Optional[str] = None,
    max_workers: Optional[Any] = None,
) -> BackpressureSignal:
    if not isinstance(payload, dict):
        return translate_backpressure(None, rclass=rclass, max_workers=_coerce_max_workers(max_workers, 6))

    mw = _coerce_max_workers(max_workers if max_workers is not None else payload.get("max_workers"), 6)
    rc = rclass if rclass is not None else payload.get("rclass")
    if not isinstance(rc, str):
        rc = None

    if any(k in payload for k in ("decision", "daemon_state", "plan", "abs_stats")):
        return translate_backpressure(
            payload.get("decision"),
            plan=payload.get("plan"),
            abs_stats=payload.get("abs_stats"),
            daemon_state=payload.get("daemon_state"),
            rclass=rc,
            max_workers=mw,
        )

    is_decision_shape = (
        any(k in payload for k in ("scores", "limits", "actions", "controller", "admission_open"))
        and "available_gib" not in payload
        and "admission" not in payload
    )
    if is_decision_shape:
        return translate_backpressure(payload, rclass=rc, max_workers=mw)
    return translate_backpressure(None, daemon_state=payload, rclass=rc, max_workers=mw)


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -B -m guardian.backpressure_protocol",
        description="Read-only cooperative backpressure translator (no disk or Guardian state writes).",
    )
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--state-json", type=Path, help="Path to a read-only JSON snapshot (Guardian state or Decision).")
    src.add_argument("--stdin", action="store_true", help="Read JSON snapshot from stdin.")
    src.add_argument("--demo", action="store_true", help="Emit a deterministic demo backpressure signal.")
    ap.add_argument("--format", choices=("json", "hook", "mcp"), default="json", help="Output schema format.")
    ap.add_argument("--rclass", default=None, help="Optional MR-Headway resource class (e.g. cpu_light, mem_heavy).")
    ap.add_argument("--max-workers", default=None, help="Caller worker ceiling (default 6).")
    args = ap.parse_args(list(argv) if argv is not None else None)

    payload: Any = None
    if args.state_json is not None:
        try:
            raw_text = args.state_json.read_text(encoding="utf-8")
            payload = json.loads(raw_text) if raw_text.strip() else {}
        except (OSError, UnicodeDecodeError, ValueError):
            payload = None
    elif args.stdin:
        try:
            raw_text = sys.stdin.read()
            payload = json.loads(raw_text) if raw_text.strip() else {}
        except (OSError, UnicodeDecodeError, ValueError):
            payload = None
    else:
        payload = _demo_payload()

    sig = _translate_payload(payload, rclass=args.rclass, max_workers=args.max_workers)
    if args.format == "hook":
        sys.stdout.write(json.dumps(format_hook_advisory(sig), separators=(",", ":"), ensure_ascii=False) + "\n")
    elif args.format == "mcp":
        sys.stdout.write(json.dumps(format_mcp_resource(sig), separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(sig.to_json(compact=True) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
