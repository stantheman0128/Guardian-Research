"""Shadow variant 2: use a predicted burst budget only to authorize increases."""
from collections import deque
from math import floor

from . import headway as hw


class ReleaseShadow:
    """Same input and output as Shadow. Never modifies the old controller or its state."""
    name = "headway_release"

    def __init__(self, profiles, variant="adaptive", cfg=None):
        self.reference = hw.Shadow(profiles, variant, cfg)
        self.cap = self.last = None
        self.reason = "start"

    def resync(self, tick):
        self.reference.resync(tick)
        self.cap = self.last = None

    def step(self, tick):
        r = self.reference
        self.direct_cap = r.step(tick)
        if r.t is None or len(r.past) < hw.HISTORY or r.control is None or self.cap is None:
            self.cap = self.direct_cap
            self.last, self.reason = tick.t, "resync"
            return self.cap
        self.cap, self.last, self.reason = decide(
            self.cap, self.last, tick, r.base, lambda: self.room(tick), r.cfg)
        return self.cap

    def room(self, tick):
        r = self.reference
        return r.control.profile.room(r.past, r.variant)


class Recent:
    """Only observed outcomes whose full forecast horizon has elapsed are eligible."""
    def __init__(self, ncpu, horizon=3):
        self.ncpu, self.horizon = ncpu, horizon
        self.trail = deque(maxlen=hw.HISTORY+horizon)
        self.mature = deque(maxlen=300)

    def append(self, cores):
        if not 0 <= cores <= self.ncpu:
            raise ValueError("invalid non-pool usage")
        self.trail.append(cores)
        if len(self.trail) == self.trail.maxlen:
            row = tuple(self.trail)
            past = row[:hw.HISTORY]
            self.mature.append((past, max(row[hw.HISTORY-1:])-past[-1]))

    def profile(self, fallback):
        if len(self.mature) < 200:
            return fallback
        return hw.fit(self.mature, self.ncpu, self.horizon, q=fallback.q, minimum=60)


class RollingRelease(ReleaseShadow):
    """Use recent bursts when available. Oldest CPU profile never crosses CPUs."""
    name = "headway_rolling"

    def resync(self, tick):
        super().resync(tick)
        p = self.reference.profiles.get(tick.ncpu)
        self.recent = Recent(tick.ncpu, p.horizon if p is not None else 3)

    def step(self, tick):
        prev = self.reference.t
        if prev is None or tick.ncpu != self.reference.ncpu or not hw.LOW_DT <= tick.t-prev <= hw.HIGH_DT:
            self.resync(tick)
        x = hw.other(tick.ncpu, tick.cpu_busy, tick.pool_cores)
        if x is not None:
            self.recent.append(x)
        return super().step(tick)

    def room(self, tick):
        r = self.reference
        return self.recent.profile(r.control.profile).room(r.past, r.variant)


def decide(held, last, tick, base, predicted_room, cfg):
    """All ceiling values in percentage points. Room and pool in cores."""
    c, m = cfg["cpu"], cfg["memory"]
    if base.cap <= held:
        if base.cap < held:
            return base.cap, tick.t, "guardian_cut"
        return held, last, "same"
    hold_rate = m["commit_fall_hold_gib_per_min"]
    if (tick.level != "ok" or not base.admission_open or base.healthy_since is None
            or tick.t-base.healthy_since < c["healthy_before_increase_seconds"]
            or (tick.commit_fall is not None and hold_rate is not None and tick.commit_fall >= hold_rate)):
        return held, last, "unhealthy"
    if tick.t-last < c["increase_spacing_seconds"]:
        return held, last, "wait"
    if tick.pool_cores < c["demand_fraction_for_increase"] * held * tick.ncpu / 100:
        return held, last, "idle"
    proposed = min(base.cap, held+c["increase_step_percentage_points"])
    if callable(predicted_room):
        predicted_room = predicted_room()
    fits = floor(100*predicted_room/tick.ncpu + 1e-9)
    if fits <= held:
        return held, last, "reserve"
    return min(proposed, fits), tick.t, "grant" if fits >= proposed else "partial"
