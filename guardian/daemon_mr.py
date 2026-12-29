"""MR-Headway CPU headroom, action application, reset, and ABS PWM modulation mixin."""
import math
import time

from . import policy as P
from . import winjob as wj
from .daemon_state import MiB
from .multires_scheduler import VERSION as MR_VERSION


class CPUHeadroomGovernor:
    """PerfIso-style dynamic CPU headroom cap shared by the live daemon and benchmarks."""

    def __init__(self, world, machine_cpus=None):
        self.world = world
        self.machine_cpus = machine_cpus
        self.pool_cap_cores = None
        self.calm_since = None
        self.relax_since = None

    def reset(self):
        self.pool_cap_cores = None
        self.calm_since = None
        self.relax_since = None

    def step(self, now, busy, pool_cores, h_cpu, *, level=None, kind=None, voice_active=False, quiet_pct=None):
        world = float(self.world)
        machine = float(self.machine_cpus if self.machine_cpus is not None else self.world)
        floor_cores = min(world, max(1.5, round(0.10 * world, 2)))
        gentle_ceiling = min(world, max(4.0, round(0.25 * world, 2)))
        decision = None
        if busy is None:
            # Core telemetry outage: fail-safe hold (never relax/uncap on unknown CPU load).
            target = self.pool_cap_cores if self.pool_cap_cores is not None else gentle_ceiling
            self.pool_cap_cores = round(min(world, max(floor_cores, target)), 2)
            self.calm_since = None
            self.relax_since = None
        else:
            busy_v = float(busy)
            cpu_busy_cores = busy_v * machine
            outside_est = max(0.0, cpu_busy_cores - pool_cores)
            probe_bad = (level in ("degraded", "severe") and kind == "probe")
            cpu_loaded = (busy_v >= 0.65)
            severe_cpu = (h_cpu < 0.15 and cpu_loaded) or (level == "severe" and kind == "probe") or (voice_active and busy_v >= 0.80)
            tight_cpu = severe_cpu or (h_cpu < 0.25 and cpu_loaded) or (busy_v >= 0.85) or probe_bad or (voice_active and busy_v >= 0.75)
            if tight_cpu and (pool_cores >= 1.5 or voice_active):
                reserve = max(3.5, 0.25 * world) if severe_cpu else max(2.0, 0.18 * world)
                target = max(floor_cores, world - outside_est - reserve)
                if severe_cpu:
                    target = min(target, max(floor_cores, pool_cores * 0.70))
                target = round(min(world, max(floor_cores, target)), 2)
                if self.pool_cap_cores is None or target < self.pool_cap_cores - 0.15:
                    before = self.pool_cap_cores
                    self.pool_cap_cores = target
                    why = (f"CPU headroom reserve ({'voice+' if voice_active else ''}"
                           f"busy={busy_v:.2f}, pool={pool_cores:.2f}, h_cpu={h_cpu:.2f})")
                    decision = {"before": before, "requested": target, "reason": why}
                self.calm_since = None
                self.relax_since = None
            elif tight_cpu and pool_cores < 1.5 and not voice_active:
                target = round(gentle_ceiling, 2)
                if self.pool_cap_cores is None or self.pool_cap_cores > target + 0.15:
                    before = self.pool_cap_cores
                    self.pool_cap_cores = target
                    why = (f"CPU gentle ceiling (outside-dominated: busy={busy_v:.2f}, "
                           f"pool={pool_cores:.2f}, h_cpu={h_cpu:.2f})")
                    decision = {"before": before, "requested": target, "reason": why}
                    self.relax_since = None
                elif self.pool_cap_cores < target - 0.15 and pool_cores < 1.0 and outside_est < 0.70 * world:
                    if self.relax_since is None:
                        self.relax_since = now
                    elif now - self.relax_since >= 5.0:
                        before = self.pool_cap_cores
                        self.pool_cap_cores = target
                        self.relax_since = None
                        why = (f"CPU relaxed to gentle ceiling (outside-dominated: busy={busy_v:.2f}, "
                               f"pool={pool_cores:.2f}, h_cpu={h_cpu:.2f})")
                        decision = {"before": before, "requested": target, "reason": why}
                else:
                    self.relax_since = None
                self.calm_since = None
            elif (self.pool_cap_cores is not None and not voice_active
                  and not probe_bad and ((h_cpu >= 0.45 and busy_v < 0.82) or busy_v < 0.60)):
                self.relax_since = None
                pressing_under_load = (pool_cores >= 0.85 * self.pool_cap_cores and busy_v >= 0.52)
                calm_hold = 3.0 if pressing_under_load else 1.5
                if self.calm_since is None:
                    self.calm_since = now
                elif now - self.calm_since >= calm_hold:
                    if pressing_under_load:
                        step = max(0.5, round(0.10 * world, 2))
                        nxt = min(self.pool_cap_cores + step, max(self.pool_cap_cores + 0.5, world - outside_est - 2.5))
                    else:
                        step = max(1.0, 0.25 * world)
                        nxt = self.pool_cap_cores + step
                    if nxt >= 0.92 * world:
                        before = self.pool_cap_cores
                        self.pool_cap_cores = None
                        self.calm_since = None
                        decision = {"before": before, "requested": None,
                                    "reason": "CPU headroom recovered; pool uncapped"}
                    else:
                        self.pool_cap_cores = round(nxt, 2)
                        self.calm_since = now
            else:
                self.calm_since = None
                self.relax_since = None
        quiet_cores = max(0.05, quiet_pct / 100.0 * world) if quiet_pct is not None else None
        if self.pool_cap_cores is not None and quiet_cores is not None:
            return min(self.pool_cap_cores, quiet_cores), decision
        return (self.pool_cap_cores if self.pool_cap_cores is not None else quiet_cores), decision


def compute_desktop_caps(pool_budget, eligible, prev_caps, class_weights):
    """Work-conserving weighted max-min water-filling caps for active desktop sessions."""
    if pool_budget is None or not eligible:
        return {}
    budget = float(pool_budget)
    prev = prev_caps or {}
    active_desk = [(k, s) for k, s in eligible if s.usage > 0.05]
    if budget <= 4.0 or len(eligible) >= 4:
        idle_cap = round(min(budget, max(0.25, min(budget * 0.25, budget / max(2, len(active_desk) + 1)))), 2)
    else:
        idle_cap = round(min(budget, max(1.0, budget * 0.5)), 2)
    desk_caps = {}
    if len(active_desk) == 1:
        only_k = active_desk[0][0]
        desk_caps[only_k] = round(budget, 2)
    elif len(active_desk) > 1:
        fair_ref = budget / len(active_desk)
        weights = {k: float(class_weights.get(s.cls, 5.0)) for k, s in active_desk}
        demand = {}
        for k, s in active_desk:
            prev_c = prev.get(k)
            pressing = ((prev_c is not None and s.usage >= 0.85 * prev_c and s.usage >= 0.25)
                        or (s.usage >= 0.85 * fair_ref))
            demand[k] = math.inf if pressing else max(0.35, s.usage * 1.35 + 0.35)
        alloc = P.weighted_maxmin(budget, demand, weights)
        rem = budget - sum(alloc.values())
        if rem > 0.05:
            total_w = sum(weights.values()) or 1.0
            for k in alloc:
                alloc[k] += rem * (weights[k] / total_w)
        for k, a in alloc.items():
            desk_caps[k] = round(min(budget, max(0.25, a)), 2)
    for k, s in eligible:
        if k not in desk_caps:
            desk_caps[k] = idle_cap
    return desk_caps


def compute_pool_caps(pool_budget, eligible_desktop, active_tree_sessions, prev_caps, class_weights):
    """Unified root (AllAgents) + peer desktop water-filling split so total pool never double-allocates."""
    if pool_budget is None:
        return None, {}
    budget = float(pool_budget)
    prev = prev_caps or {}
    active_tree = [(k, s) for k, s in active_tree_sessions if s.usage > 0.05]
    tree_usage = sum(s.usage for _, s in active_tree)
    active_desk = [(k, s) for k, s in eligible_desktop if s.usage > 0.05]
    if tree_usage <= 0.05:
        return budget, compute_desktop_caps(budget, eligible_desktop, prev, class_weights)
    if not active_desk:
        return round(budget, 2), compute_desktop_caps(budget, eligible_desktop, prev, class_weights)

    n_units = 1 + len(active_desk)
    fair_ref = budget / n_units
    weights = {"__root__": sum(float(class_weights.get(s.cls, 5.0)) for _, s in active_tree)}
    demand = {}
    prev_r = prev.get("__root__")
    root_pressing = ((prev_r is not None and tree_usage >= 0.85 * prev_r and tree_usage >= 0.25)
                     or (tree_usage >= 0.85 * fair_ref))
    demand["__root__"] = math.inf if root_pressing else max(0.35, tree_usage * 1.35 + 0.35)
    for k, s in active_desk:
        weights[k] = float(class_weights.get(s.cls, 5.0))
        prev_c = prev.get(k)
        pressing = ((prev_c is not None and s.usage >= 0.85 * prev_c and s.usage >= 0.25)
                    or (s.usage >= 0.85 * fair_ref))
        demand[k] = math.inf if pressing else max(0.35, s.usage * 1.35 + 0.35)
    alloc = P.weighted_maxmin(budget, demand, weights)
    rem = budget - sum(alloc.values())
    if rem > 0.05:
        total_w = sum(weights.values()) or 1.0
        for k in alloc:
            alloc[k] += rem * (weights[k] / total_w)
    floor = min(0.25, budget / n_units)
    raw = {k: min(budget, max(floor, float(alloc[k]))) for k in alloc}
    excess = sum(raw.values()) - budget
    if excess > 1e-6:
        spare = {k: max(0.0, v - floor) for k, v in raw.items()}
        total_spare = sum(spare.values())
        if total_spare > 1e-6:
            for k in raw:
                raw[k] -= excess * (spare[k] / total_spare)
    root_cap = round(min(budget, max(floor, raw["__root__"])), 2)
    desk_caps = {}
    for k, _ in active_desk:
        desk_caps[k] = round(min(budget, max(floor, raw[k])), 2)
    idle_cap = round(min(budget, max(0.25, min(budget * 0.25, budget / max(2, len(active_desk) + 2)))), 2)
    for k, _ in eligible_desktop:
        if k not in desk_caps:
            desk_caps[k] = idle_cap
    return root_cap, desk_caps


def mr_queue_order(waiting, now, slot_idx=0, *, aging_tau_s=2.0, max_wait_s=6.0, srpt_ratio=2, class_weights=None):
    """MR-Headway 1:1 aged-SRPT + FIFO dual-queue ordering with exempt first and anti-starvation."""
    weights = {"focus": 8.0, "normal": 5.0, "batch": 2.0} if class_weights is None else class_weights
    use_fifo = (srpt_ratio >= 1 and slot_idx % srpt_ratio == 0)
    tau = max(0.01, float(aging_tau_s))

    def key(r):
        cls = r.get("cls", "normal")
        t_req = float(r.get("t_request", now))
        est_s = max(0.25, float(r.get("est_s") if r.get("est_s") is not None else 30.0))
        if cls == "exempt":
            return (-1, t_req, 0.0)
        wait = max(0.0, now - t_req)
        if wait >= max_wait_s:
            return (0, t_req, -est_s)
        if use_fifo:
            return (1, t_req, 0.0)
        w = max(0.1, float(weights.get(cls, 5.0)))
        score = (est_s / w) / (1.0 + wait / tau)
        return (1, score, t_req)

    return sorted(waiting, key=key)


class MRMixin:
    """Mixin owning active MR-Headway dynamic CPU headroom, action application, reset, and ABS PWM loop."""

    def _mr_update_cpu_headroom(self, now, busy, mr_dec, level, kind, voice_active):
        """PerfIso-style dynamic CPU headroom cap (uses machine_cpus for GetSystemTimes busy fraction)."""
        h_cpu = float((mr_dec.scores or {}).get("h_cpu", 1.0))
        gov = getattr(self, "_mr_cpu_gov", None)
        if gov is None:
            gov = self._mr_cpu_gov = CPUHeadroomGovernor(self.world, machine_cpus=wj.NCPU)
        gov.world = self.world
        gov.machine_cpus = wj.NCPU
        gov.pool_cap_cores = getattr(self, "_mr_pool_cap_cores", None)
        gov.calm_since = getattr(self, "_mr_cpu_calm_since", None)
        gov.relax_since = getattr(self, "_mr_cpu_relax_since", None)
        eff, dec = gov.step(
            now, busy, self.pool_cores, h_cpu,
            level=level, kind=kind, voice_active=voice_active,
            quiet_pct=self._quiet_ceiling_percent(),
        )
        self._mr_pool_cap_cores = gov.pool_cap_cores
        self._mr_cpu_calm_since = gov.calm_since
        self._mr_cpu_relax_since = gov.relax_since
        if dec is not None:
            self.decide("mr_cpu_headroom", "AllAgents", before=dec["before"], requested=dec["requested"],
                        reason=dec["reason"], policy_version=MR_VERSION)
        return eff

    def _abs_want(self, k, base_cap, now, pool_budget=None):
        """The CPU state of a session under ABS. Without a cap: pulses. With one: the cap times the duty, held steady.
        Pulsing a capped job made it pay for the pause twice: over a 0.6-core cap a 40% duty left a median 9% of what
        the cap alone gave, against 36% without a cap (45 paired trials under a capped outer job, 2026-12-22)."""
        if base_cap is not None:
            # the budget is part of the state: a job's cap is a share of the pool job's, so it is written again with it
            return ("abs_cap", max(0.01, base_cap * self._abs_act.duty(k)), pool_budget)
        return ("abs_pause",) if self._abs_act.sample_brake(now, k) else ("none",)

    def _note_pause(self, k, paused, now):
        """How long a reflex pause really held: from the write that set it to the write that lifted it (issue #16)."""
        on = self.__dict__.setdefault("_mr_pause_on", {})
        if paused:
            on.setdefault(k, now)
        elif k in on:
            self.__dict__.setdefault("_mr_pause_ms", {})[k] = round((now - on.pop(k)) * 1000.0, 1)

    def _mr_reapply_now(self):
        dec = getattr(self, "_mr_last_dec", None)
        if dec is None:
            return
        pool_budget = self.active_pool_cap_cores()
        self._mr_apply_actions(time.monotonic(), {}, dec, {}, pool_budget=pool_budget)

    def _mr_apply_actions(self, now, sanitized, mr_dec, mem, pool_budget=None):
        from .multires_daemon_adapter import CLASS_WEIGHTS, is_io_rate_unsupported_error
        live_keys = set(self.sessions)
        for stale_k in [k for k in self._mr_abs_base_caps if k not in live_keys]:
            self._mr_abs_base_caps.pop(stale_k, None)
        self._mr_io_capped &= live_keys
        for stale_k in [k for k in self._mr_io_totals if k not in live_keys]:
            self._mr_io_totals.pop(stale_k, None)
        prev_caps = dict(self._mr_session_caps)
        prev_root = getattr(self, "_mr_root_cap_cores", None)
        if prev_root is not None:
            prev_caps["__root__"] = prev_root
        self._mr_session_caps.clear()
        if hasattr(self, "_mr_pause_until"):
            self._mr_pause_until.clear()
        if hasattr(self, "_mr_paused_keys"):
            self._mr_paused_keys.clear()
        applied_cache = getattr(self, "_abs_applied_state", None)
        if applied_cache is None:
            applied_cache = self._abs_applied_state = {}
        for stale_k in [k for k in applied_cache if k not in live_keys]:
            applied_cache.pop(stale_k, None)
        reg = getattr(self, "_pid_registry", None)
        root_cap = None
        desk_caps = {}
        if pool_budget is not None:
            eligible = [
                (k, s) for k, s in self.sessions.items()
                if s.desktop and s.cls != "exempt" and not (s.paused or self.providers[s.provider]["paused"])
            ]
            active_tree = [
                (k, s) for k, s in self.sessions.items()
                if not s.desktop and s.cls != "exempt" and not (s.paused or self.providers[s.provider]["paused"])
            ]
            root_cap, desk_caps = compute_pool_caps(pool_budget, eligible, active_tree, prev_caps, CLASS_WEIGHTS)
        self._mr_root_cap_cores = root_cap
        try:
            if root_cap is not None:
                self.root.set_cpu(max_cores=root_cap)
            else:
                self.root.set_cpu()
            self._mr_root_check(root_cap)
        except OSError as e:
            self.log(f"mr_headway root.set_cpu failed: {e}")
        pulse_now = time.monotonic()
        for k, s in self.sessions.items():
            manual_pause = bool(s.paused or self.providers[s.provider]["paused"])
            if s.cls == "exempt":
                self._mr_abs_base_caps.pop(k, None)
                applied_cache.pop(k, None)
                self._restore_session_io_overrides(s)
                if k in self._mr_io_capped:
                    try:
                        s.job.set_io_rate(None)
                        self._mr_io_capped.discard(k)
                    except OSError as e:
                        self.log(f"lifting exempt I/O rate cap on {k} failed: {e}")
                try:
                    s.job.set_cpu_rate(1) if manual_pause else s.job.set_cpu()
                    self._note_pause(k, False, time.monotonic())
                except OSError as e:
                    self.log(f"setting exempt CPU state on {k} failed: {e}")
                continue
            if manual_pause:
                self._mr_abs_base_caps.pop(k, None)
                applied_cache.pop(k, None)
                try:
                    s.job.set_cpu_rate(1)
                    self._note_pause(k, False, time.monotonic())  # from here on it is the person's pause
                except OSError as e:
                    self.log(f"pausing {k} failed: {e}")
                continue
            act = sanitized.get(k) or {}
            try:
                pids = s.job.pids()
            except OSError:
                pids = []
            want_io = act.get("io_priority")
            if want_io == "very_low":
                added = {}
                for pid in pids:
                    if self._mr_io_prio_pids.get(pid) != "very_low":
                        if wj.set_io_priority(pid, "very_low"):
                            self._mr_io_prio_pids[pid] = "very_low"
                            if reg is not None:
                                reg.set_io(pid, "very_low")
                            added[pid] = "very_low"
                if added:
                    self.io_override = {**self.io_override, **added}
            else:
                lifted = [p for p in pids if p in self._mr_io_prio_pids]
                for pid in lifted:
                    if reg is not None and pid in reg:
                        reg.restore_pid(pid, self.agent_io)
                    else:
                        wj.set_io_priority(pid, self.agent_io)
                    self._mr_io_prio_pids.pop(pid, None)
                if lifted:
                    lifted_set = set(lifted)
                    self.io_override = {p: v for p, v in self.io_override.items() if p not in lifted_set}
            rate = act.get("io_rate_mib_s")
            tr = getattr(self, "_mr_translator", None)
            io_ok = tr.is_io_rate_supported(k) if tr is not None else self._mr_io_supported
            if io_ok and rate is not None:
                iops = max(1, int(round(float(rate) * MiB / wj.IO_RATE_UNIT)))
                try:
                    s.job.set_io_rate(iops)
                    self._mr_io_capped.add(k)
                except OSError as e:
                    if is_io_rate_unsupported_error(e):
                        self._mr_io_supported = False
                        if tr is not None:
                            tr.record_io_rate_error(e, target="*")
                        self.decide("mr_io_rate_fallback", k, error=str(e),
                                    reason="Windows rejected IoRateControl (0xC00000BB); ABS PWM fallback active",
                                    policy_version=MR_VERSION)
                    else:
                        self.log(f"mr_headway set_io_rate on {k} failed: {e}")
            elif k in self._mr_io_capped:
                try:
                    s.job.set_io_rate(None)
                    self._mr_io_capped.discard(k)
                except OSError as e:
                    self.log(f"mr_headway clearing io_rate on {k} failed: {e}")
            if act.get("trim"):
                for pid in pids:
                    wj.trim_working_set(pid)
            raw_cap = (max(0.01, float(act["cpu_cap_pct"]) / 100.0 * self.world)
                       if act.get("cpu_cap_pct") is not None else None)
            desk_cap = desk_caps.get(k)
            if raw_cap is not None and desk_cap is not None:
                base_cap = min(raw_cap, desk_cap)
            else:
                base_cap = raw_cap if raw_cap is not None else desk_cap
            try:
                pause_until_map = getattr(self, "_mr_pause_until", None)
                if pause_until_map is None:
                    pause_until_map = self._mr_pause_until = {}
                paused_keys = getattr(self, "_mr_paused_keys", None)
                if paused_keys is None:
                    paused_keys = self._mr_paused_keys = set()
                if act.get("paused"):
                    s.job.set_cpu_rate(1)
                    self._note_pause(k, True, time.monotonic())
                    applied_cache[k] = ("paused",)
                    paused_keys.add(k)
                    pu = act.get("pause_until")
                    if pu is not None:
                        pause_until_map[k] = float(pu)
                    else:
                        pause_until_map.pop(k, None)
                elif self._abs_act is not None and self._abs_act.is_modulating(k):
                    paused_keys.discard(k)
                    pause_until_map.pop(k, None)
                    want_st = self._abs_want(k, base_cap, pulse_now, pool_budget)
                    if applied_cache.get(k) != want_st:
                        if want_st[0] == "abs_pause":
                            s.job.set_cpu_rate(1)
                        elif want_st[0] == "abs_cap":
                            self._set_session_cpu_cores(s, want_st[1], pool_budget)
                        else:
                            s.job.set_cpu()
                        applied_cache[k] = want_st
                elif base_cap is not None:
                    paused_keys.discard(k)
                    pause_until_map.pop(k, None)
                    self._set_session_cpu_cores(s, base_cap, pool_budget)
                    applied_cache[k] = ("cap", base_cap)
                else:
                    paused_keys.discard(k)
                    pause_until_map.pop(k, None)
                    s.job.set_cpu()
                    applied_cache[k] = ("none",)
                if not act.get("paused"):
                    self._note_pause(k, False, time.monotonic())
                self._mr_abs_base_caps[k] = base_cap
                if base_cap is not None:
                    self._mr_session_caps[k] = round(base_cap, 2)
            except OSError as e:
                self.log(f"mr_headway cpu action on {k} failed: {e}")

    def _mr_root_check(self, want):
        """Read AllAgents' cap back, as policy 7's apply_cap does. The next tick writes it again; the ledger gets one
        row when the kernel starts to disagree."""
        rb = self.root.cpu()
        have = rb.get("cores") if rb.get("mode") != "none" else None
        ok = have is None if want is None else have is not None and abs(have - want) <= 0.02 * wj.NCPU / 16 + 0.01
        if not ok and not getattr(self, "_mr_root_off", False):
            self.decide("mr_cap_mismatch", "AllAgents", requested=want, readback=rb,
                        reason="AllAgents' CPU cap read back differs from the one just written",
                        policy_version=MR_VERSION)
        self._mr_root_off = not ok

    def _filter_mr_events(self, events, sanitized):
        """Convert ABS-yielded DDR5 mem pauses into accurate abs_mem_engage/release ledger entries."""
        yielded = getattr(self, "_mr_abs_yielded_mem", None)
        if yielded is None:
            yielded = self._mr_abs_yielded_mem = set()
        live_keys = set(self.sessions)
        abs_act = getattr(self, "_abs_act", None)
        shadow = bool(getattr(self, "shadow_mode", False))
        held = getattr(self, "_mr_pause_ms", None) or {}
        for stale_k in [k for k in getattr(self, "_mr_pause_on", None) or () if k not in live_keys]:
            self._mr_pause_on.pop(stale_k, None)
        out = []
        released = set()
        for ev in events:
            kind = ev.get("kind") or "mr_event"
            tgt = ev.get("target") or "pool"
            if kind == "reflex_mem_pause" and abs_act is not None and not shadow:
                act = (sanitized or {}).get(tgt) or {}
                if not act.get("paused") and "abs_mem" in str(act.get("reason") or ""):
                    if tgt not in yielded:
                        yielded.add(tgt)
                        out.append({
                            "kind": "abs_mem_engage",
                            "target": tgt,
                            "reason": f"{ev.get('reason') or 'h_mem low'} -> smoothed via Memory ABS PWM",
                        })
                    continue
            elif kind == "reflex_unpause" and tgt in yielded:
                if abs_act is None or not abs_act.is_modulating(tgt):
                    yielded.discard(tgt)
                    if tgt not in released:
                        released.add(tgt)
                        out.append({
                            "kind": "abs_mem_release",
                            "target": tgt,
                            "reason": ev.get("reason") or "Memory ABS modulation ended",
                        })
                continue
            elif kind == "reflex_mem_release" and tgt in yielded:
                yielded.discard(tgt)
                released.add(tgt)
                out.append({
                    "kind": "abs_mem_release",
                    "target": tgt,
                    "reason": ev.get("reason") or "h_mem recovered; Memory ABS released",
                })
                continue
            if kind in ("reflex_unpause", "reflex_mem_release", "reflex_io_release") and tgt in held:
                ev = {**ev, "readback": {"paused_ms": held.pop(tgt)}}
            out.append(ev)
        brakes = getattr(getattr(self, "_mr_ctrl", None), "brakes", {}) or {}
        for k in [k for k in held if k not in brakes]:
            del held[k]  # its brake went without a row, as on an exemption: not the next brake's time
        for k in list(yielded):
            if k not in live_keys:
                yielded.discard(k)
                if k not in released:
                    released.add(k)
                    out.append({
                        "kind": "abs_mem_release",
                        "target": k,
                        "reason": "session exited; Memory ABS released",
                    })
            elif abs_act is not None and not abs_act.is_modulating(k) and k not in brakes:
                yielded.discard(k)
                if k not in released:
                    released.add(k)
                    out.append({
                        "kind": "abs_mem_release",
                        "target": k,
                        "reason": "Memory ABS modulation ended",
                    })
        return out

    def _mr_reset(self, keep_agent_io=False):
        if getattr(self, "_abs_act", None) is not None:
            self._abs_act.reset()
        yielded = getattr(self, "_mr_abs_yielded_mem", None)
        if yielded is not None:
            yielded.clear()
        ctrl = getattr(self, "_mr_ctrl", None)
        if ctrl is not None and hasattr(ctrl, "reset"):
            ctrl.reset()
        self._mr_abs_base_caps.clear()
        gov = getattr(self, "_mr_cpu_gov", None)
        if gov is not None:
            gov.reset()
        self._mr_pool_cap_cores = None
        self._mr_root_cap_cores = None
        self._mr_cpu_calm_since = None
        self._mr_cpu_relax_since = None
        self._mr_session_caps.clear()
        if hasattr(self, "_mr_pause_until"):
            self._mr_pause_until.clear()
        if hasattr(self, "_mr_paused_keys"):
            self._mr_paused_keys.clear()
        if hasattr(self, "_mr_last_sanitized"):
            self._mr_last_sanitized.clear()
        applied_cache = getattr(self, "_abs_applied_state", None)
        if applied_cache is not None:
            applied_cache.clear()
        failed_io = set()
        for k in list(self._mr_io_capped):
            s = self.sessions.get(k)
            if s is not None:
                try:
                    s.job.set_io_rate(None)
                except OSError as e:
                    failed_io.add(k)
                    self.log(f"mr_headway reset clearing io_rate on {k} failed: {e}")
        self._mr_io_capped = failed_io
        if keep_agent_io:
            live_mem = self.members()
            reg = getattr(self, "_pid_registry", None)
            for pid in list(self._mr_io_prio_pids):
                if pid not in live_mem:
                    continue
                if reg is not None and pid in reg:
                    reg.restore_pid(pid, self.agent_io, live_members=live_mem)
                else:
                    wj.set_io_priority(pid, self.agent_io)
        self._mr_io_prio_pids.clear()
        self._mr_last_dec = self._mr_last_plan = None

    def abs_loop(self):
        while not self.stop.is_set():
            act = self._abs_act
            pause_until_map = getattr(self, "_mr_pause_until", None)
            if not self.control or self.shadow_mode or (act is None and not pause_until_map):
                applied_cache = getattr(self, "_abs_applied_state", None)
                if applied_cache:
                    applied_cache.clear()
                self.stop.wait(0.20)
                continue
            active_any = False
            with self.lock:
                applied_cache = getattr(self, "_abs_applied_state", None)
                if applied_cache is None:
                    applied_cache = self._abs_applied_state = {}
                paused_keys = getattr(self, "_mr_paused_keys", None)
                if paused_keys is None:
                    paused_keys = self._mr_paused_keys = set()
                live_keys = set(self.sessions)
                for stale_k in [k for k in applied_cache if k not in live_keys]:
                    applied_cache.pop(stale_k, None)
                if pause_until_map:
                    for stale_k in [k for k in pause_until_map if k not in live_keys]:
                        pause_until_map.pop(stale_k, None)
                paused_keys &= live_keys
                now = time.monotonic()
                pool_budget = self.active_pool_cap_cores()
                for k, s in list(self.sessions.items()):
                    if s.cls == "exempt" or s.paused or self.providers[s.provider]["paused"]:
                        applied_cache.pop(k, None)
                        if pause_until_map:
                            pause_until_map.pop(k, None)
                        paused_keys.discard(k)
                        continue
                    pu = pause_until_map.get(k) if pause_until_map else None
                    if pu is not None:
                        if now >= pu:
                            pause_until_map.pop(k, None)
                            paused_keys.discard(k)
                            bcap = self._mr_abs_base_caps.get(k)
                            try:
                                if bcap is not None:
                                    self._set_session_cpu_cores(s, bcap, pool_budget)
                                    applied_cache[k] = ("cap", bcap)
                                else:
                                    s.job.set_cpu()
                                    applied_cache[k] = ("none",)
                                self._note_pause(k, False, time.monotonic())
                            except OSError:
                                pass
                        else:
                            active_any = True
                            continue
                    if act is None or not act.is_modulating(k):
                        continue
                    bcap = self._mr_abs_base_caps.get(k)
                    active_any = active_any or bcap is None
                    want = self._abs_want(k, bcap, now, pool_budget)
                    if applied_cache.get(k) != want:
                        try:
                            if want[0] == "abs_pause":
                                s.job.set_cpu_rate(1)
                            elif want[0] == "abs_cap":
                                self._set_session_cpu_cores(s, want[1], pool_budget)
                            else:
                                s.job.set_cpu()
                            applied_cache[k] = want
                        except OSError:
                            pass
            self.stop.wait(0.02 if active_any else 0.20)
