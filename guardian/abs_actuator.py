"""Pure, deterministic software PWM Pulse ABS actuator v2 for Guardian / MR-Headway.

Kernel-first design:
  * When Windows accepts Job-level ``IoRateControl`` (``io_rate_supported=True``), native ``io_rate_mib_s`` is
    PRESERVED for uncached IOPS throttling; CPU PWM assist layers on top ONLY for cached writers when
    ``h_flush < io_flush_assist_line`` (because cached writes into the Modified Page List bypass ``IoRateControl``,
    see ``guardian/winjob.py:520``).
  * When Windows rejects ``IoRateControl`` with ``NTSTATUS 0xC00000BB`` (``io_rate_supported=False``), this
    actuator strips ``io_rate_mib_s`` so the caller never spams failing Win32 calls, and synthesizes smooth
    fractional throttling via 10 Hz Job-CPU pulsing (``set_cpu_rate(1)`` vs full roll).
  * For DDR5 memory bandwidth (where Windows has NO native bandwidth priority), optional ``enable_mem_abs``
    modulates ALL active memory streamers proportionally with evenly staggered phases, keeping hard
    ``paused=True`` + ``trim=True`` untouched during genuine RAM/Commit shortages.

Pure module: ZERO Win32 calls, ZERO clock reads, ZERO randomness. Every timestamp is passed in explicitly.

Attribution (keep this paragraph when editing):
  * Stan's concept: car-following targeted braking and software ABS pulse modulation for smooth headroom sharing
    without wheel lockup (2026-12-20).
  * AI-implemented prototype: all defaults in ``ABSConfig`` and the slip-guard / staggering mechanics were written
    by an AI agent as trial prototype values pending Stan's review and final opt-in.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

from .multires_scheduler import AgentTask, Decision, TaskAction, clamp


@dataclass
class ABSConfig:
    """Trial parameters for deterministic 10 Hz PWM pulse ABS v2 (all values editable by Stan)."""
    pulse_period_s: float = 0.10              # 10 Hz PWM cycle (5 x 20 ms sub-ticks)
    min_duty: float = 0.15                    # tighter floor for severe pressure, still non-zero (no lockup)
    max_duty: float = 0.80                    # above this roll fraction, run free without pulsing
    max_continuous_brake_s: float = 0.16      # hard anti-lockout ceiling on any single PWM brake pulse
    ref_min_io_mib_s: float = 20.0            # aligned with MRConfig.io_rate_min_obs_mib_s
    enable_io_abs: bool = True                # enable I/O flush assist (kernel-first) & 0xC00000BB PWM fallback
    io_flush_assist_line: float = 0.25        # layer CPU PWM assist on cached writers when h_flush < this
    io_flush_duty_cap: float = 0.45           # cap roll fraction during cached-write flush assist
    enable_mem_abs: bool = False              # proportional staggered DDR5 bandwidth pulsing
    mem_abs_line: float = 0.55                # engage proportional DDR5 ABS early once h_mem < this
    mem_duty_hi: float = 0.70                 # gentle roll fraction right at h_mem == mem_abs_line
    mem_duty_lo: float = 0.15                 # tight roll fraction at h_mem <= 0.15 (leaves 85% clean DDR5)
    mem_stagger_all: bool = True              # split agg_duty across all active mem streamers with staggered phases
    slip_guard_s: float = 1.6                 # release if I/O headroom fails to improve after this much ABS
    slip_min_gain: float = 0.02               # minimum headroom gain required to keep ABS engaged past slip_guard_s
    slip_cooldown_s: float = 0.8              # release window after slip guard trips
    slip_guard_on_mem: bool = False           # off by default: steady low DDR5 latency is success, not failure
    # v3 closed-loop ABS (opt-in): fast slip tighten + true over-brake early release
    enable_closed_loop: bool = False          # off by default to preserve v2 open-loop behavior
    cl_slip_mult: float = 0.72                # multiplicative duty cut on immediate foreground slip (> budget)
    cl_release_margin: float = 0.85           # foreground clearly calm when lat <= margin * budget
    cl_release_calm_samples: int = 3          # consecutive calm fast-probe samples before releasing brake
    cl_release_step: float = 0.08             # additive duty recovery per calm sample once release triggers
    cl_min_duty_floor: float = 0.12           # hard anti-lockup floor even under repeated slips
    compensate_pwm: bool = False             # opt in to elapsed-time correction on uncapped jobs only
    rotate_mem_ticks: bool = True            # avoid aliasing when a roll window is shorter than one tick


def turn_open(slot: int, rank: int, count: int, duty: float) -> bool:
    """Distribute equal-duty grants cyclically across ticks, including fractional totals.

    With a stable group, the first k ticks grant floor(k * count * duty) turns.
    Concurrent grants differ by at most one, as do cumulative grants per worker.
    """
    rate = count * duty
    first = math.floor(slot * rate + 1e-9)
    stop = math.floor((slot + 1) * rate + 1e-9)
    return (rank - first) % count < stop - first


@dataclass
class _TaskABSState:
    task_id: str
    phase_offset: float
    duty: float = 1.0
    channel: Optional[str] = None
    active_since: Optional[float] = None
    h_at_start: Optional[float] = None
    cooldown_until: float = -1e18
    brake_on_since: Optional[float] = None
    last_sample_t: Optional[float] = None
    last_brake: bool = False
    roll_error_s: float = 0.0
    sampled_duty: Optional[float] = None
    sampled_offset: float = 0.0
    step_s: float = 0.020
    mem_rank: int = -1
    mem_count: int = 0

    def forget_pulses(self):
        self.roll_error_s = 0.0
        self.sampled_duty = None
        self.step_s = 0.020


def _roll_time(start: float, elapsed: float, period: float, duty: float) -> float:
    """Ideal seconds rolling in [start, start + elapsed), relative to the task's phase origin."""
    phase = start % period
    width = period * duty
    whole, final = divmod(phase + elapsed, period)
    return whole * width + min(width, final) - min(width, phase)


def _compensated_brake(st: _TaskABSState, t: float, dt: float, period: float) -> bool:
    """Quantize the next open/closed interval while repaying the previous time error.

    This tracks the requested waveform, not work completed or real CPU consumption. A gap
    of at least one period drops the carry. Never replay missed pulses after a stall.
    """
    if dt >= period:
        st.forget_pulses()
    if st.sampled_duty is not None:
        if not dt:
            return st.last_brake
        ideal = _roll_time(t - dt - st.sampled_offset, dt, period, st.sampled_duty)
        actual = 0.0 if st.last_brake else dt
        st.roll_error_s = clamp(st.roll_error_s + ideal - actual, -0.5 * period, 0.5 * period)
        st.step_s += 0.25 * (dt - st.step_s)
    st.sampled_duty, st.sampled_offset = st.duty, st.phase_offset
    step = min(st.step_s, 0.5 * period)
    due = _roll_time(t - st.phase_offset, step, period, st.duty) + st.roll_error_s
    return due < 0.5 * step


class ABSActuator:
    """Deterministic pulse-width modulator translating MR-Headway Decisions into sub-tick brake signals."""

    VERSION = "guardian-abs/3"

    def __init__(self, config: Optional[ABSConfig] = None):
        self.c = config or ABSConfig()
        self._states: Dict[str, _TaskABSState] = {}
        self._next_slot: int = 0
        self._turn_t = None
        self._turn_slot = -1
        self._pulses: int = 0
        self._brake_s: float = 0.0
        self._roll_s: float = 0.0
        self._slip_guard_releases: int = 0
        self._io_abs_ticks: int = 0
        self._io_flush_assist_ticks: int = 0
        self._mem_abs_ticks: int = 0
        self._io_rate_stripped_ticks: int = 0
        self._cl_calm_streak: int = 0
        self._cl_slip_tightens: int = 0
        self._cl_overbrake_releases: int = 0

    def reset(self) -> None:
        self._states.clear()
        self._next_slot = 0
        self._turn_t = None
        self._turn_slot = -1
        self._pulses = 0
        self._brake_s = 0.0
        self._roll_s = 0.0
        self._slip_guard_releases = 0
        self._io_abs_ticks = 0
        self._io_flush_assist_ticks = 0
        self._mem_abs_ticks = 0
        self._io_rate_stripped_ticks = 0
        self._cl_calm_streak = 0
        self._cl_slip_tightens = 0
        self._cl_overbrake_releases = 0

    def _ensure_state(self, task_id: str) -> _TaskABSState:
        st = self._states.get(task_id)
        if st is None:
            period = max(0.02, self.c.pulse_period_s)
            offset = (self._next_slot % 4) * (period / 4.0)
            self._next_slot += 1
            st = _TaskABSState(task_id=task_id, phase_offset=offset)
            self._states[task_id] = st
        return st

    def _action_dict(self, act) -> Dict:
        if isinstance(act, TaskAction):
            return asdict(act)
        if isinstance(act, dict):
            return dict(act)
        return asdict(TaskAction())

    def update_targets(
        self,
        t: float,
        decision: Decision,
        running: List[AgentTask],
        io_rate_supported: bool = False,
        ram_short: bool = False,
    ) -> Dict[str, Dict]:
        """Translate one control-tick Decision into sanitized per-task hardware actions + PWM duty targets."""
        c = self.c
        period = max(0.02, c.pulse_period_s)
        live_ids = {x.task_id for x in running}
        for tid in [k for k in self._states if k not in live_ids]:
            del self._states[tid]

        scores = decision.scores or {}
        h_io_eff = float(scores.get("h_io_eff", scores.get("h_io", 1.0)))
        h_flush = float(scores.get("h_flush", 1.0))
        h_mem = float(scores.get("h_mem_bandwidth", scores.get("h_mem", 1.0)))

        # Active DDR5 memory streamers sorted deterministically for non-overlapping phase staggering.
        mem_streamers: List[AgentTask] = sorted(
            (x for x in running
             if (x.rclass == "mem_heavy" or (x.rclass == "mixed" and x.ram() >= 0.3))
             # v8 (#17): I/O alone moves too little memory for a CPU brake to matter. The bar falls with the duty, or
             # the brake itself would push a light session under it and release it every other tick.
             and x.cores() >= 0.05 * max(self.c.min_duty, self.duty(x.task_id))),
            key=lambda x: x.task_id,
        )
        mem_streamer_idx = {x.task_id: idx for idx, x in enumerate(mem_streamers)}
        n_mem = max(1, len(mem_streamers))

        # Proportional DDR5 aggregate duty curve across [0.15, mem_abs_line].
        frac = clamp((h_mem - 0.15) / max(1e-6, c.mem_abs_line - 0.15), 0.0, 1.0)
        agg_mem_duty = c.mem_duty_lo + frac * (c.mem_duty_hi - c.mem_duty_lo)
        per_mem_duty = (
            clamp(agg_mem_duty / n_mem, c.min_duty, c.max_duty)
            if c.mem_stagger_all
            else clamp(agg_mem_duty, c.min_duty, c.max_duty)
        )
        # Fallback single top offender when mem_stagger_all is False.
        top_mem_id: Optional[str] = None
        if c.enable_mem_abs and not ram_short and not c.mem_stagger_all and h_mem < c.mem_abs_line and mem_streamers:
            top_mem_id = max(mem_streamers, key=lambda x: (x.ram(), x.task_id)).task_id

        out: Dict[str, Dict] = {}
        for x in running:
            tid = x.task_id
            st = self._ensure_state(tid)
            act = self._action_dict(decision.actions.get(tid))
            raw_rate = act.get("io_rate_mib_s")
            is_paused = bool(act.get("paused"))
            is_trim = bool(act.get("trim"))

            # Slip-guard check on any task already under PWM modulation.
            check_slip = st.active_since is not None and st.channel is not None and (
                st.channel != "mem" or c.slip_guard_on_mem
            )
            if check_slip:
                h_cur = h_io_eff if st.channel == "io" else h_mem
                if t - st.active_since >= c.slip_guard_s:
                    gain = h_cur - (st.h_at_start if st.h_at_start is not None else h_cur)
                    if gain < c.slip_min_gain:
                        st.cooldown_until = t + c.slip_cooldown_s
                        st.active_since = None
                        st.h_at_start = None
                        st.brake_on_since = None
                        self._slip_guard_releases += 1
                    else:
                        st.active_since = t
                        st.h_at_start = h_cur

            in_cooldown = t < st.cooldown_until
            target_duty = 1.0
            target_ch: Optional[str] = None

            # 1) Kernel-first I/O ABS:
            #    - Unsupported (0xC00000BB): strip io_rate_mib_s and use tight PWM fallback.
            #    - Supported: keep native io_rate_mib_s; add PWM assist ONLY on cached writers during hot flush.
            if raw_rate is not None:
                is_cached_writer = (x.writes() >= 1.0) or (x.io_mib_s * x.write_frac >= 1.0)
                obs_io = max(x.io(), float(raw_rate), c.ref_min_io_mib_s)
                raw_frac = float(raw_rate) / obs_io
                if not io_rate_supported:
                    act["io_rate_mib_s"] = None
                    self._io_rate_stripped_ticks += 1
                    act["io_priority"] = act.get("io_priority") or "very_low"
                    if c.enable_io_abs and not is_paused and not in_cooldown:
                        cand = min(raw_frac, h_io_eff + 0.25)
                        if cand <= c.max_duty:
                            target_duty = clamp(cand, c.min_duty, c.max_duty)
                            target_ch = "io"
                            act["reason"] = (act.get("reason") or "reflex io") + " + abs_io_fb"
                            self._io_abs_ticks += 1
                else:
                    # Preserve native kernel IoRateControl for uncached IOPS.
                    if (
                        c.enable_io_abs
                        and is_cached_writer
                        and h_flush < c.io_flush_assist_line
                        and not is_paused
                        and not in_cooldown
                    ):
                        assist = clamp(min(raw_frac, c.io_flush_duty_cap), c.min_duty, c.max_duty)
                        target_duty = assist
                        target_ch = "io"
                        act["reason"] = (act.get("reason") or "reflex io") + " + abs_flush"
                        self._io_abs_ticks += 1
                        self._io_flush_assist_ticks += 1

            # 2) Proportional staggered multi-streamer DDR5 ABS (never overrides genuine RAM shortage + trim).
            mem_reason = "mem" in str(act.get("reason") or "").lower()
            mem_pause_yield = (
                is_paused
                and not ram_short
                and not is_trim
                and (x.rclass in ("mem_heavy", "mixed") or mem_reason)
            )
            in_mem_proactive = (
                c.enable_mem_abs
                and not ram_short
                and not is_trim
                and h_mem < c.mem_abs_line
                and (tid in mem_streamer_idx if c.mem_stagger_all else tid == top_mem_id)
            )
            if c.enable_mem_abs and not ram_short and not is_trim and (mem_pause_yield or in_mem_proactive):
                if tid in mem_streamer_idx:
                    st.phase_offset = (mem_streamer_idx[tid] / n_mem) * period
                if mem_pause_yield:
                    act["paused"] = False
                    is_paused = False
                if not is_paused and not in_cooldown:
                    if per_mem_duty < target_duty:
                        target_duty = per_mem_duty
                        target_ch = "mem"
                    tag = " -> abs_mem" if mem_pause_yield else " + abs_mem"
                    act["reason"] = (act.get("reason") or "mem_tight") + tag
                    self._mem_abs_ticks += 1

            # 3) Hard pause (real RAM shortage or severe stall escalated by controller) overrides PWM.
            if is_paused:
                target_duty = 0.0
                target_ch = None

            st.mem_rank = mem_streamer_idx.get(tid, -1) if target_ch == "mem" else -1
            st.mem_count = n_mem
            prev_ch = st.channel
            st.duty = target_duty
            st.channel = target_ch
            if c.compensate_pwm and (target_ch is None or target_ch != prev_ch):
                st.forget_pulses()
            if 0.0 < target_duty < 1.0 and target_ch is not None:
                if st.active_since is None or prev_ch != target_ch:
                    st.active_since = t
                    st.h_at_start = h_io_eff if target_ch == "io" else h_mem
            else:
                st.active_since = None
                st.h_at_start = None
                if target_duty >= 1.0:
                    st.brake_on_since = None

            out[tid] = act

        return out

    def note_discontinuity(self, t: float) -> None:
        """Reset elapsed-time anchors after a sleep/wake or control-loop stall gap."""
        for st in self._states.values():
            st.active_since = None
            st.h_at_start = None
            st.brake_on_since = None
            st.last_sample_t = t
            st.forget_pulses()

    def sample_brake(self, t: float, task_id: str) -> bool:
        """Return True iff ``task_id`` should be held in a brake pulse (``set_cpu_rate(1)``) at time ``t``."""
        st = self._states.get(task_id)
        if st is None:
            return False

        if st.last_sample_t is not None and t < st.last_sample_t:
            t = st.last_sample_t
        dt = 0.0
        if st.last_sample_t is not None and t > st.last_sample_t:
            dt = min(0.5, t - st.last_sample_t)
        st.last_sample_t = t

        if st.duty >= 1.0:
            want = False
            st.brake_on_since = None
        elif st.duty <= 0.0:
            want = True
            if st.brake_on_since is None:
                st.brake_on_since = t
        else:
            period = max(0.02, self.c.pulse_period_s)
            if self.c.compensate_pwm:
                want = _compensated_brake(st, t, dt, period)
                # Do not plan another full tick past the guard. A late wake can still overrun it.
                if st.brake_on_since is not None and t - st.brake_on_since + st.step_s > (
                        self.c.max_continuous_brake_s + 1e-9):
                    want = False
            elif (self.c.rotate_mem_ticks and self.c.mem_stagger_all and st.channel == "mem"
                  and st.mem_rank >= 0 and st.mem_count > 1 and period * st.duty < 0.020):
                # Six 15 ms windows cannot be sampled fairly at five ticks per 100 ms.
                # The daemon supplies a common timestamp for the entire batch.
                # Count actual dispatches. Dividing wall time by 20 ms skips turns
                # even at 21 ms cadence, causing simultaneous safety releases.
                if t != self._turn_t:
                    self._turn_t = t
                    self._turn_slot += 1
                want = not turn_open(self._turn_slot, st.mem_rank, st.mem_count, st.duty)
            else:
                phase = ((t - st.phase_offset) % period) / period
                want = phase >= st.duty
            if (want and st.brake_on_since is not None
                    and t - st.brake_on_since >= self.c.max_continuous_brake_s - 1e-9):
                want = False
            if want:
                if st.brake_on_since is None:
                    st.brake_on_since = t
            else:
                st.brake_on_since = None

        if dt > 0.0:
            if st.last_brake:
                self._brake_s += dt
            else:
                self._roll_s += dt
        if want and not st.last_brake:
            self._pulses += 1
        st.last_brake = want
        return want

    def step_fast_feedback(
        self,
        t: float,
        fg_lat_ms: float,
        budget_ms: float,
        active_ids: Optional[List[str]] = None,
    ) -> Dict[str, float]:
        """Sub-second closed-loop ABS v3 feedback (slip tighten + over-brake early release).

        Call at fast probe cadence (e.g. 20-60 Hz) when ``enable_closed_loop=True``:
          * Slip (``fg_lat_ms > budget_ms``): tighten active tasks immediately & stagger phases.
          * Calm (``fg_lat_ms <= cl_release_margin * budget_ms`` for ``cl_release_calm_samples``):
            detect over-braking and release duty back toward 1.0 instead of waiting for the 1 s loop.
          * Sweet spot (between margin and budget): hold steady without oscillation.
        Never releases a hard-paused task (``duty <= 0.0``).
        """
        c = self.c
        if not c.enable_closed_loop or budget_ms <= 0.0:
            return {k: st.duty for k, st in self._states.items()}

        period = max(0.02, c.pulse_period_s)
        targets = sorted(active_ids) if active_ids is not None else sorted(self._states.keys())
        n_tgt = max(1, len(targets))
        floor_d = max(0.05, min(c.min_duty, c.cl_min_duty_floor))

        if fg_lat_ms > budget_ms:
            self._cl_calm_streak = 0
            changed = False
            for idx, tid in enumerate(targets):
                st = self._ensure_state(tid)
                if st.duty <= 0.0:
                    continue  # preserve hard pause (e.g. RAM shortage)
                st.phase_offset = (idx / n_tgt) * period
                base = st.duty if st.duty < 1.0 else min(
                    c.max_duty, c.mem_duty_hi / n_tgt if c.mem_stagger_all else c.mem_duty_hi)
                nxt = clamp(base * c.cl_slip_mult, floor_d, c.max_duty)
                if nxt < st.duty - 1e-6:
                    st.duty = nxt
                    st.channel = st.channel or "mem"
                    if st.active_since is None:
                        st.active_since = t
                    changed = True
            if changed:
                self._cl_slip_tightens += 1
        elif fg_lat_ms <= c.cl_release_margin * budget_ms:
            self._cl_calm_streak += 1
            if self._cl_calm_streak >= max(1, int(c.cl_release_calm_samples)):
                released = False
                for tid in targets:
                    st = self._states.get(tid)
                    if st is None or st.duty <= 0.0 or st.duty >= 1.0:
                        continue
                    nxt = st.duty + c.cl_release_step
                    if nxt > c.max_duty:
                        st.duty = 1.0
                        st.channel = None
                        st.active_since = None
                        st.brake_on_since = None
                        if c.compensate_pwm:
                            st.forget_pulses()
                    else:
                        st.duty = nxt
                    released = True
                if released:
                    self._cl_overbrake_releases += 1
        else:
            # Sweet spot: holding right below the budget line -> keep steady, reset calm counter.
            self._cl_calm_streak = 0

        return {tid: self._states[tid].duty for tid in targets if tid in self._states}

    def is_modulating(self, task_id: str) -> bool:
        st = self._states.get(task_id)
        return bool(st is not None and 0.0 < st.duty < 1.0)

    def duty(self, task_id: str) -> float:
        st = self._states.get(task_id)
        return 1.0 if st is None else st.duty

    def stats(self) -> Dict:
        return {
            "pulses": self._pulses,
            "brake_s": round(self._brake_s, 3),
            "roll_s": round(self._roll_s, 3),
            "slip_guard_releases": self._slip_guard_releases,
            "io_abs_ticks": self._io_abs_ticks,
            "io_flush_assist_ticks": self._io_flush_assist_ticks,
            "mem_abs_ticks": self._mem_abs_ticks,
            "io_rate_stripped_ticks": self._io_rate_stripped_ticks,
            "cl_slip_tightens": self._cl_slip_tightens,
            "cl_overbrake_releases": self._cl_overbrake_releases,
        }
