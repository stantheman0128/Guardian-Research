"""CPU reserve estimator and shadow cap. Pure, no live daemon or OS operations."""
from collections import defaultdict, deque
from dataclasses import dataclass
from math import ceil, floor, isfinite

from . import policy

LOW_DT, HIGH_DT = .75, 1.35
HISTORY = 4


def other(ncpu, busy, pool):
    """Observed cores outside the pool. Allow for ledger rounding."""
    if not all(isinstance(x, (int, float)) and isfinite(x) for x in (ncpu, busy, pool)):
        return None
    if ncpu <= 0 or not 0 <= busy <= 1 or not 0 <= pool <= min(ncpu, ncpu * busy + .1):
        return None
    return max(0., ncpu * busy - pool)


def context(past, ncpu):
    """Load decile and recent peak-to-trough range relative to capacity."""
    level = min(9, int(10 * past[-1] / ncpu))
    span = (max(past) - min(past)) / ncpu
    return level, int(span >= .04) + int(span >= .15)


def quantile(values, q):
    return sorted(values)[ceil(len(values) * q) - 1]


@dataclass(frozen=True)
class Profile:
    ncpu: int
    horizon: int
    q: float
    minimum: int
    cells: dict   # cell name -> [sample count, reserve in cores]

    def reserve(self, key, variant="adaptive"):
        level, swing = key
        if variant == "none":
            return 0.
        candidates = {"fixed": [], "level": [str(level)],
                      "adaptive": [f"{level}.{swing}", str(level)]}[variant]
        for cell in candidates:
            if cell in self.cells and self.cells[cell][0] >= self.minimum:
                return self.cells[cell][1]
        return self.cells["all"][1]

    def room(self, past, variant="adaptive"):
        if len(past) != HISTORY or any(not 0 <= x <= self.ncpu for x in past):
            raise ValueError("need four consecutive observations in cores")
        free = self.ncpu - past[-1]
        return max(0., free - self.reserve(context(past, self.ncpu), variant))


def fit(examples, ncpu, horizon=3, q=.95, minimum=200):
    """examples yields (past, observed positive peak increase) within training ONLY."""
    if not (0 < q < 1 and horizon >= 1 and ncpu > 0 and minimum >= 1):
        raise ValueError("invalid profile parameters")
    bins = defaultdict(list)
    for past, burst in examples:
        if len(past) != HISTORY or not 0 <= burst <= ncpu or any(not 0 <= x <= ncpu for x in past):
            raise ValueError("invalid training example")
        level, swing = context(past, ncpu)
        for k in ("all", str(level), f"{level}.{swing}"):
            bins[k].append(burst)
    if len(bins["all"]) < minimum:
        raise ValueError("insufficient calibration data")
    return Profile(ncpu, horizon, q, minimum, {k: [len(v), quantile(v, q)] for k, v in bins.items()})


class Governor:
    """Rate-limit recovery, never exceed the separate Guardian ceiling."""
    def __init__(self, profile, variant="adaptive"):
        self.profile, self.variant = profile, variant
        self.last = self.release = None

    def reset(self, t, cap):
        self.last, self.release = cap, t

    def step(self, t, past, ceiling, cfg):
        if not (isfinite(t) and 0 <= ceiling <= 100):
            raise ValueError("invalid time or policy ceiling")
        if self.last is None:
            self.reset(t, ceiling)
        room_pct = 100 * self.profile.room(past, self.variant) / self.profile.ncpu
        low = cfg["cpu"]["minimum_cap_percent"]
        target = min(ceiling, max(low, floor(room_pct + 1e-9)))
        # Apply cuts immediately. Re-open gradually after a stable interval.
        if target < self.last:
            self.last, self.release = target, t
        elif target > self.last and t - self.release >= cfg["cpu"]["increase_spacing_seconds"]:
            self.last = min(target, self.last + cfg["cpu"]["increase_step_percentage_points"])
            self.release = t
        return self.last, room_pct < low


class Shadow:
    """Adapter for testbed step(tick). Call resync at each startup even without a gap."""
    name = "headway"

    def __init__(self, profiles, variant="adaptive", cfg=None):
        self.profiles, self.variant = profiles, variant
        self.cfg = policy.DEFAULTS if cfg is None else cfg
        self.past = deque(maxlen=HISTORY)
        self.t = self.ncpu = None
        self.base = self.control = None
        self.below_floor = False

    def resync(self, tick):
        self.t, self.ncpu = None, tick.ncpu
        self.past.clear()
        self.base = policy.CapState(cap=tick.cap_recorded)
        profile = self.profiles.get(tick.ncpu)
        if profile and profile.ncpu != tick.ncpu:
            raise ValueError("wrong CPU profile")
        self.control = Governor(profile, self.variant) if profile else None

    def step(self, tick):
        self.below_floor = False
        value = other(tick.ncpu, tick.cpu_busy, tick.pool_cores)
        if (value is None or tick.mode == "ROLLED_BACK" or not isfinite(tick.t)
                or tick.available_gib is None or tick.headroom_gib is None):
            self.resync(tick)
            return tick.cap_recorded
        if (self.t is None or tick.ncpu != self.ncpu or not LOW_DT <= tick.t - self.t <= HIGH_DT):
            self.resync(tick)
        self.t = tick.t
        sample = policy.Sample(t=tick.t, age_s=0., cpu_busy=tick.cpu_busy, pool_cores=tick.pool_cores,
                               available_gib=tick.available_gib, commit_headroom_gib=tick.headroom_gib,
                               commit_fall_gib_per_min=tick.commit_fall, experience=tick.level,
                               experience_kind=tick.kind, ncpu=tick.ncpu)
        self.base, _ = policy.cap_step(self.base, sample, self.cfg)
        self.past.append(value)
        if self.control is None or len(self.past) < HISTORY:
            return self.base.cap
        cap, self.below_floor = self.control.step(tick.t, self.past, self.base.cap, self.cfg)
        return cap
