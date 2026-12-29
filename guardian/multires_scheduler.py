"""MR-Headway: a multi-resource headway and concurrency scheduler. Pure decision core: no Win32 call, no clock, no
randomness. Every input arrives as plain values (time included), so a recorded run replays tick by tick, and the same
controller objects drive the live host bench (docs/capstone/multires/host_bench.py) and the simulator
(docs/capstone/multires/sim_bench.py).

Attribution (keep this paragraph when editing):
  * Stan's concepts: the car-following metaphor (2026-11-03: agents follow the foreground "close, at speed, without
    colliding", braking fast when the car ahead brakes), "can it be 0.9 instead of 0.8 with the same experience"
    (2026-11-03), "the SSD must keep a buffer" and one buffer per resource (2026-12-06), objective B (2026-11-08:
    maximise what the agents get while the experience stays within delta of no-session), and the 2026-11-28
    statement of the goal (use the agents' resources as fully as possible under an experience baseline).
  * AI-implemented prototype: every mechanism below (headroom scores, leading-indicator projection, class-separated
    concurrency gate, aging SRPT dispatch, targeted reflex brake, the baseline adapters) and every threshold in
    MRConfig were written by an AI agent (scheduler-author, Antigravity swarm, 2026-12-20) as a research prototype.
    The thresholds are trial values, not Stan's decisions; Stan owns the final definitions, thresholds and rules.

Interface (shared by every controller):
    ctrl.step(sample: MultiResSample, running: list[AgentTask], queued: list[AgentTask]) -> Decision
Call it once per control tick (0.2 s recommended; the Guardian baselines aggregate into their own 1 s windows).
`running` = tasks started and not finished, paused ones included; `queued` = tasks waiting to start. The caller
starts decision.admit in order, sets every running task to decision.actions[task_id] (a full desired state, so it is
idempotent), applies pool_cap_pct / pool_priority / io_priority / memory_priority to the agent pool, and starts new
tasks with the pool defaults. Decision.to_dict() is the JSON schema.
"""
import math
from collections import deque
from dataclasses import asdict, dataclass, field, fields, replace
from types import SimpleNamespace

from . import headway as hw
from . import policy
from .headway_release import RollingRelease

VERSION = "mr-headway/8"
RESOURCE_CLASSES = ("cpu_light", "cpu_heavy", "mem_heavy", "io_heavy", "mixed")
CPU_CLASSES = frozenset(("cpu_light", "cpu_heavy"))
IO_CHANNEL = frozenset(("io_heavy", "mem_heavy", "mixed"))     # tasks that use the SSD (mem_heavy: paging, spill)
MEM_CHANNEL = frozenset(("mem_heavy", "mixed"))                # tasks that take RAM worth gating
FRAME_PERIOD_MS = 1000.0 / 60.0
IO_PRIORITIES = ("normal", "low", "very_low")


# ---- small numeric helpers -------------------------------------------------------------------------------------

def num(v):
    """A finite float, or None (NaN, inf, bool, str, None all give None)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except (OverflowError, ValueError):
        return None
    return f if math.isfinite(f) else None


def clamp(x, lo=0.0, hi=1.0):
    return lo if x < lo else hi if x > hi else x


def ramp(x, lo, hi):
    """0 at or below lo, 1 at or above hi, linear between; None in -> 0 (no evidence is no pressure)."""
    if x is None:
        return 0.0
    if hi <= lo:
        return 1.0 if x >= hi else 0.0
    return clamp((x - lo) / (hi - lo))


class Trend:
    """Least-squares slope (units per second) of the readings inside the last window_s. None until min_points
    readings span at least min_span_s (prevents a single step allocation from extrapolating to OOM)."""

    def __init__(self, window_s=1.0, min_points=3, min_span_s=0.0):
        self.window_s, self.min_points, self.min_span_s = window_s, min_points, min_span_s
        self.rows = deque()

    def add(self, t, v):
        if v is not None:
            self.rows.append((t, v))
        while self.rows and t - self.rows[0][0] > self.window_s:
            self.rows.popleft()

    def slope(self):
        if len(self.rows) < self.min_points:
            return None
        if self.rows[-1][0] - self.rows[0][0] < self.min_span_s:
            return None
        n = len(self.rows)
        mt = sum(t for t, _ in self.rows) / n
        mv = sum(v for _, v in self.rows) / n
        den = sum((t - mt) ** 2 for t, _ in self.rows)
        if den <= 1e-12:
            return None
        return sum((t - mt) * (v - mv) for t, v in self.rows) / den


# ---- inputs ----------------------------------------------------------------------------------------------------

@dataclass
class MultiResSample:
    """One control tick of machine and foreground readings. None = not measured this tick."""
    t: float                                  # seconds, monotonic
    dt: float = 0.2                           # seconds since the previous tick
    ncpu: int = 16                            # logical CPUs open to the agents (cpu_busy is over these)
    cpu_busy: float = None                    # 0..1
    pool_cores: float = None                  # CPU cores the agent pool used over dt
    fg_frame_p95_ms: float = None             # foreground frame INTERVAL p95 (60 fps cadence = 16.7 ms)
    fg_frame_drop_pct: float = None           # % of frames over deadline in the tick
    fg_disk_p95_ms: float = None              # foreground cold 4 KiB read / metadata latency p95
    fg_mem_touch_p95_ms: float = None         # foreground working-set page-touch latency p95
    avail_ram_gib: float = None
    commit_headroom_gib: float = None
    commit_fall_gib_per_min: float = None     # positive while headroom falls
    hard_faults_s: float = None               # hard page faults per second, machine-wide
    disk_busy_pct: float = None
    disk_queue: float = None                  # current disk queue length
    disk_read_ms: float = None                # device average read latency
    disk_write_ms: float = None
    modified_gib: float = None                # Modified page list (dirty, not yet flushed)
    modified_rise_mib_s: float = None         # its rate of change, MiB/s (None: derived from modified_gib)
    fg_active: bool = True                    # the foreground is interactive right now
    # optional extras, used by the Guardian baselines
    fg_frame_max_ms: float = None             # worst frame interval in the tick
    disk_reads_s: float = None                # reads per second (Guardian ignores latency of < 1 read/s)
    agent_io_share: float = None              # agents' share of all I/O bytes (Guardian's disk veto)
    machine_cpus: int = None                  # every logical CPU; None = ncpu
    fg_probe_t: float = None                  # when the foreground probe last answered; None: a new answer each tick

    def clean(self):
        """A copy with every non-finite number set to None and ranges enforced; never raises."""
        kw = {}
        for f in fields(self):
            v = getattr(self, f.name)
            if f.name == "fg_active":
                kw[f.name] = bool(v) if v is not None else True
            else:
                kw[f.name] = num(v)
        kw["t"] = kw["t"] if kw["t"] is not None else 0.0
        kw["dt"] = kw["dt"] if kw["dt"] is not None and kw["dt"] > 0 else 0.2
        kw["ncpu"] = max(1, int(kw["ncpu"])) if kw["ncpu"] is not None else 16
        kw["machine_cpus"] = max(kw["ncpu"], int(kw["machine_cpus"])) if kw["machine_cpus"] is not None else None
        if kw["cpu_busy"] is not None:
            kw["cpu_busy"] = clamp(kw["cpu_busy"])
        for k in ("pool_cores", "fg_frame_p95_ms", "fg_frame_drop_pct", "fg_disk_p95_ms", "fg_mem_touch_p95_ms",
                  "hard_faults_s", "disk_busy_pct", "disk_queue", "disk_read_ms", "disk_write_ms", "modified_gib",
                  "fg_frame_max_ms", "disk_reads_s", "avail_ram_gib"):
            if kw[k] is not None and kw[k] < 0:
                kw[k] = 0.0
        if kw["agent_io_share"] is not None:
            kw["agent_io_share"] = clamp(kw["agent_io_share"])
        return MultiResSample(**kw)


@dataclass
class AgentTask:
    """One agent tool call (or work unit). Estimates come before it starts; obs_* are live readings while it runs."""
    task_id: str
    session_id: str = "s0"
    rclass: str = "mixed"                     # one of RESOURCE_CLASSES; unknown -> mixed (the conservative gate)
    est_duration_s: float = 60.0              # expected run time when run alone
    ram_gib: float = 0.5                      # expected RAM footprint
    io_mib_s: float = 0.0                     # expected I/O rate
    cpu_cores: float = 1.0                    # expected CPU cores while it runs
    weight: float = 1.0                       # session weight (focus 8, normal 5, batch 2 in Guardian terms)
    enqueue_t: float = 0.0                    # when it asked to run (anti-starvation aging)
    write_frac: float = 0.5                   # share of its I/O that is writes (dirty pages that flush later)
    started_t: float = None
    progress: float = None                    # 0..1 of the work done, if the task reports it
    obs_cpu_cores: float = None
    obs_ram_gib: float = None
    obs_io_mib_s: float = None
    obs_write_mib_s: float = None

    def norm(self):
        rc = self.rclass if self.rclass in RESOURCE_CLASSES else "mixed"
        est = num(self.est_duration_s)
        w = num(self.weight)
        return replace(self, rclass=rc, est_duration_s=est if est is not None and est > 0 else 60.0,
                       ram_gib=max(0.0, num(self.ram_gib) or 0.0), io_mib_s=max(0.0, num(self.io_mib_s) or 0.0),
                       cpu_cores=max(0.0, num(self.cpu_cores) if num(self.cpu_cores) is not None else 1.0),
                       weight=w if w is not None and w > 0 else 1.0,
                       enqueue_t=num(self.enqueue_t) if num(self.enqueue_t) is not None else 0.0,
                       write_frac=clamp(num(self.write_frac) if num(self.write_frac) is not None else 0.5),
                       progress=clamp(num(self.progress)) if num(self.progress) is not None else None,
                       obs_cpu_cores=num(self.obs_cpu_cores), obs_ram_gib=num(self.obs_ram_gib),
                       obs_io_mib_s=num(self.obs_io_mib_s), obs_write_mib_s=num(self.obs_write_mib_s))

    def remaining_s(self, now):
        if self.progress is not None:
            return self.est_duration_s * (1 - self.progress)
        if self.started_t is not None and num(self.started_t) is not None:
            return max(0.05 * self.est_duration_s, self.est_duration_s - (now - self.started_t))
        return self.est_duration_s

    def ram(self):
        return self.obs_ram_gib if self.obs_ram_gib is not None else self.ram_gib

    def io(self):
        return self.obs_io_mib_s if self.obs_io_mib_s is not None else self.io_mib_s

    def writes(self):
        return self.obs_write_mib_s if self.obs_write_mib_s is not None else self.io() * self.write_frac

    def cores(self):
        return self.obs_cpu_cores if self.obs_cpu_cores is not None else self.cpu_cores


# ---- output ----------------------------------------------------------------------------------------------------

@dataclass
class TaskAction:
    """Desired state of one running task. Defaults = run free with the pool defaults."""
    paused: bool = False
    io_priority: str = None                   # None = the pool's io_priority
    io_rate_mib_s: float = None               # None = no I/O rate cap
    cpu_cap_pct: float = None                 # percent of ncpu (the pool's CPUs); None = no per-task cap
    trim: bool = False                        # trim its working set once, on this tick
    reason: str = ""
    pause_until: float = None                 # monotonic expiry for sub-tick bounded-pause unpause


@dataclass
class Decision:
    controller: str
    t: float
    pool_cap_pct: float = None                # hard CPU cap of the whole pool, % of ncpu; None = no cap
    pool_priority: str = "normal"             # normal | below_normal | idle (relative to the foreground)
    io_priority: str = "normal"               # normal | low | very_low
    memory_priority: str = "normal"           # normal | low | very_low
    admission_open: bool = True
    admit: list = field(default_factory=list)     # task_ids to start now, in this order
    actions: dict = field(default_factory=dict)   # task_id -> TaskAction for EVERY running task
    scores: dict = field(default_factory=dict)    # headroom 0..1 (1 = plenty) and raw pressures
    limits: dict = field(default_factory=dict)    # dynamic concurrency limits
    events: list = field(default_factory=list)    # discrete decisions: {"kind", "target", "reason"}
    notes: list = field(default_factory=list)

    def to_dict(self):
        d = asdict(self)
        d["actions"] = {k: asdict(v) if isinstance(v, TaskAction) else dict(v) for k, v in self.actions.items()}
        return d

    def braked(self):
        """task_ids whose action is not the free default."""
        return sorted(k for k, a in self.actions.items()
                      if a.paused or a.io_priority or a.io_rate_mib_s is not None or a.cpu_cap_pct is not None)


def fifo(tasks):
    return sorted(tasks, key=lambda x: (x.enqueue_t, x.task_id))


class Controller:
    """Base: admit everything at once in arrival order (bounded by max_running), touch nothing."""
    name = "base"
    pool_priority = io_priority = memory_priority = "normal"

    def __init__(self, cfg=None, max_running=None, pool_priority=None):
        self.cfg = policy.DEFAULTS if cfg is None else policy.merged(policy.DEFAULTS, cfg)
        self.max_running = max_running

    def reset(self):
        pass

    def _admit_all(self, running, queued):
        room = math.inf if self.max_running is None else max(0, self.max_running - len(running))
        return [x.task_id for x in fifo(queued)][:room if room != math.inf else None]

    def step(self, sample, running, queued):
        s = sample.clean()
        running = [x.norm() for x in running]
        queued = [x.norm() for x in queued]
        return Decision(self.name, s.t, None, self.pool_priority, self.io_priority, self.memory_priority, True,
                        self._admit_all(running, queued), {x.task_id: TaskAction() for x in running})


class UncontrolledController(Controller):
    """Windows on its own: normal priority, no cap, every task starts when it asks. pool_priority is accepted and
    ignored so make_controller(arm, pool_priority=...) works for every arm."""
    name = "uncontrolled"


class PriorityOnlyController(Controller):
    """Only lower the agents' CPU, I/O and memory priority (E9's arm); no cap, no gate, no brake."""
    name = "priority_only"
    io_priority = memory_priority = "low"

    def __init__(self, cfg=None, max_running=None, pool_priority="below_normal"):
        super().__init__(cfg, max_running)
        self.pool_priority = pool_priority


# ---- Guardian policy/7 adapter ---------------------------------------------------------------------------------

class _Window:
    """Folds 0.2 s ticks into Guardian's 1 s windows."""

    def __init__(self, seconds=1.0):
        self.seconds, self.rows, self.span = seconds, [], 0.0

    def add(self, s):
        self.rows.append(s)
        self.span += s.dt
        return self.span >= self.seconds - 1e-6

    def fold(self):
        rows, self.rows, self.span = self.rows, [], 0.0

        def vals(k):
            return [getattr(r, k) for r in rows if getattr(r, k) is not None]

        def mean(k):
            v = vals(k)
            return sum(v) / len(v) if v else None

        def top(k):
            v = vals(k)
            return max(v) if v else None

        def low(k):
            v = vals(k)
            return min(v) if v else None
        last = rows[-1]
        fmax = top("fg_frame_max_ms")
        return SimpleNamespace(
            t=last.t, ncpu=last.ncpu, machine_cpus=last.machine_cpus, cpu_busy=mean("cpu_busy"),
            pool_cores=mean("pool_cores"), fg_active=any(r.fg_active for r in rows),
            frame_p95=mean("fg_frame_p95_ms"), frame_max=fmax if fmax is not None else top("fg_frame_p95_ms"),
            drop=mean("fg_frame_drop_pct"), avail=low("avail_ram_gib"), commit=low("commit_headroom_gib"),
            commit_fall=top("commit_fall_gib_per_min"), busy=top("disk_busy_pct"), queue=top("disk_queue"),
            read_ms=top("disk_read_ms"), write_ms=top("disk_write_ms"), reads_s=mean("disk_reads_s"),
            share=mean("agent_io_share"))


class Policy7Controller(Controller):
    """Faithful adapter around guardian.policy (policy/7 defaults unless cfg overrides): cap_step on the 2-of-3
    probe vote, disk_step's ladder on the disk's own counters, memory_step's trim/pause ladder, and Guardian's
    admission() for every queued task in FIFO order (AgentTask carries numeric weight, not Guardian's string
    class, so FIFO matches equal-class class_fifo). Runs on 1 s windows like the daemon.
    Bench mapping (documented assumptions, not Guardian code): probe lag = frame interval p95 - 16.7 ms; a disk
    window without disk_reads_s counts as 100 reads/s when it has a read latency; the agents' I/O share defaults to
    1.0 while any running task does I/O (the bench pool is the only heavy I/O source on its CPUs); the disk ladder
    acts on the session with the most I/O bytes over share_seconds, which is the storage attribution the daemon
    would confirm in that sandbox."""
    name = "guardian_policy7"
    io_priority = memory_priority = "low"

    def __init__(self, cfg=None, max_running=None, pool_priority="below_normal", window_s=1.0):
        super().__init__(cfg, max_running)
        self.pool_priority, self.window_s = pool_priority, window_s
        self.reset()

    def reset(self):
        c = self.cfg
        self.cap_state = policy.CapState(cap=float(c["cpu"]["initial_cap_percent"]))
        self.disk_state, self.mem_state = policy.DiskState(), policy.MemState()
        self.levels = deque(maxlen=8)
        self.disk_levels = deque(maxlen=64)
        self.io_rows = deque()
        self.commit_rows = deque()
        self.win = _Window(self.window_s)
        self.experience = None
        self.disk_level = None
        self.last_trim = -math.inf
        self.trim_now = False
        self.events_pending = []

    # -- the CPU cap path (HeadwayV1215Controller overrides this) --
    def _cap(self, w, ps):
        self.cap_state, d = policy.cap_step(self.cap_state, ps, self.cfg)
        if d:
            self.events_pending.append({"kind": d["kind"], "target": "pool", "reason": d["reason"]})
        return self.cap_state.cap, self.cap_state

    def _window(self, w, running):
        c, obs, dk = self.cfg, self.cfg["observation"], self.cfg["disk"]
        level = None
        if w.fg_active and w.frame_p95 is not None:
            lag95 = max(0.0, w.frame_p95 - FRAME_PERIOD_MS)
            lagmax = max(lag95, (w.frame_max or w.frame_p95) - FRAME_PERIOD_MS)
            level = policy.probe_window_level({"lag_p95_ms": lag95, "lag_max_ms": lagmax,
                                               "drop_pct": w.drop or 0.0, "frames": 60}, obs)
        self.levels.append(level)
        self.experience = policy.sustained(list(self.levels))
        # commit fall: the sample's value, or Guardian's own block-median rate over the readings
        fall = w.commit_fall
        if w.commit is not None:
            self.commit_rows.append((w.t, w.commit))
            while self.commit_rows and w.t - self.commit_rows[0][0] > c["memory"]["commit_fall_window_seconds"]:
                self.commit_rows.popleft()
            if fall is None:
                fall = policy.commit_fall_rate(list(self.commit_rows), c["memory"]["commit_fall_window_seconds"])
        ps = policy.Sample(t=w.t, age_s=0.0, cpu_busy=w.cpu_busy, pool_cores=w.pool_cores, available_gib=w.avail,
                           commit_headroom_gib=w.commit, commit_fall_gib_per_min=fall, experience=self.experience,
                           experience_kind="probe" if self.experience else None, pool_priority=self.pool_priority
                           if self.pool_priority in ("below_normal", "normal") else "below_normal",
                           ncpu=w.ncpu, machine_cpus=w.machine_cpus)
        cap, cap_state = self._cap(w, ps)
        # memory ladder
        agents_gib = sum(x.ram() for x in running)
        self.mem_state, md = policy.memory_step(self.mem_state, ps, agents_gib, c)
        self.trim_now = False
        if md:
            self.events_pending.append({"kind": md["kind"], "target": "pool", "reason": md["reason"]})
        if self.mem_state.rung >= 1 and w.t - self.last_trim >= c["memory"]["pressure_trim_spacing_seconds"]:
            self.trim_now, self.last_trim = True, w.t
        # disk ladder
        reads = w.reads_s if w.reads_s is not None else (100.0 if w.read_ms is not None else None)
        dw = {"busy": w.busy, "read_ms": w.read_ms, "write_ms": w.write_ms, "queue": w.queue, "reads_s": reads,
              "seconds": self.window_s}
        self.disk_levels.append((w.t, policy.disk_window_level(dw, dk)))
        self.disk_level = policy.disk_experience(list(self.disk_levels), w.t, dk)
        by = {}
        for x in running:
            if x.io() > 0:
                by[x.session_id] = by.get(x.session_id, 0.0) + x.io() * 2 ** 20 * self.window_s
        self.io_rows.append((w.t, by))
        while self.io_rows and w.t - self.io_rows[0][0] >= dk["share_seconds"]:
            self.io_rows.popleft()
        sessions_bytes = {}
        for _, row in self.io_rows:
            for k, b in row.items():
                sessions_bytes[k] = sessions_bytes.get(k, 0.0) + b
        live = {x.session_id for x in running}
        sessions_bytes = {k: b for k, b in sessions_bytes.items() if k in live}
        share = w.share if w.share is not None else (1.0 if any(sessions_bytes.values()) else None)
        attribution = None
        if self.disk_level in ("degraded", "severe") and sessions_bytes and any(sessions_bytes.values()):
            total = sum(sessions_bytes.values())
            top = max(sorted(sessions_bytes), key=lambda k: sessions_bytes[k])
            frac = sessions_bytes[top] / total if total else 0.0
            attribution = {"target": top, "share_ops": frac, "share_bytes": frac, "disk": "disk0", "windows": 1}
        self.disk_state, dd = policy.disk_step(self.disk_state, w.t, self.disk_level, policy.disk_calm(dw, dk),
                                               share, sessions_bytes, [], c, attribution=attribution)
        if dd:
            self.events_pending.append({"kind": dd["kind"], "target": dd.get("target"), "reason": dd["reason"]})
        return ps

    def step(self, sample, running, queued):
        s = sample.clean()
        running = [x.norm() for x in running]
        queued = [x.norm() for x in queued]
        self.events_pending = []
        if self.win.add(s):
            self._window(self.win.fold(), running)
        else:
            self.trim_now = False
        c = self.cfg
        cap = self.cap_state.cap
        # admission, every tick, on the newest reading
        ps = policy.Sample(t=s.t, age_s=0.0, cpu_busy=s.cpu_busy, pool_cores=s.pool_cores,
                           available_gib=s.avail_ram_gib, commit_headroom_gib=s.commit_headroom_gib, ncpu=s.ncpu)
        unused = sum(max(0.0, x.ram_gib - (x.obs_ram_gib if x.obs_ram_gib is not None else x.ram_gib))
                     for x in running)
        admit, room = [], (math.inf if self.max_running is None else max(0, self.max_running - len(running)))
        gate_state = self._admission_state()
        for x in fifo(queued):
            if len(admit) >= room:
                break
            ok, _, _ = policy.admission(x.ram_gib, ps, unused, unused, gate_state, c)
            if ok:
                admit.append(x.task_id)
                unused += x.ram_gib
        # actions: the disk ladder on its target session, the memory ladder on the pool
        steps = policy.disk_steps(c)
        taken = steps[:self.disk_state.rung]
        pause_mem = None
        if self.mem_state.rung >= 2 and running:
            by = {}
            for x in running:
                by[x.session_id] = by.get(x.session_id, 0.0) + x.ram()
            pause_mem = max(sorted(by), key=lambda k: by[k])
        actions = {}
        for x in running:
            a = TaskAction(trim=self.trim_now)
            if self.disk_state.target == x.session_id and taken:
                a.io_priority = "very_low" if "priority" in taken else None
                if "rate_cap" in taken and c["disk"]["rate_cap_iops"] is not None:
                    a.io_rate_mib_s = c["disk"]["rate_cap_iops"] * 8192 / 2 ** 20  # MaxIops counts in 8 KiB
                a.paused = "pause" in taken
                a.reason = "disk ladder: " + ",".join(taken)
            if pause_mem == x.session_id:
                a.paused, a.reason = True, (a.reason + "; " if a.reason else "") + "memory pause"
            actions[x.task_id] = a
        return Decision(self.name, s.t, cap, self.pool_priority, self.io_priority, self.memory_priority,
                        gate_state.admission_open, admit, actions,
                        scores={"experience": self.experience, "disk_experience": self.disk_level},
                        limits={"cap_pct": cap, "disk_rung": self.disk_state.rung, "mem_rung": self.mem_state.rung},
                        events=list(self.events_pending), notes=list(gate_state.notes))

    def _admission_state(self):
        return self.cap_state


# ---- headway 12-15 adapter -------------------------------------------------------------------------------------

def default_headway_profile(ncpu, reserve_cores=None, q=0.95):
    """A flat stand-in burst table for guardian.headway when no measured one is given: every context reserves
    reserve_cores (default 15% of ncpu). RollingRelease replaces it with the machine's own bursts after 200 mature
    seconds, so it only shapes the first minutes of a run."""
    reserve = 0.15 * ncpu if reserve_cores is None else float(reserve_cores)
    reserve = clamp(reserve, 0.0, float(ncpu))
    return hw.fit([((0.0,) * hw.HISTORY, reserve)] * 200, ncpu, q=q, minimum=200)


class HeadwayV1215Controller(Policy7Controller):
    """Faithful adapter around guardian.headway_release.RollingRelease (the 12-15 third design): the CPU cap is the
    rolling-release cap fed with Guardian's own ticks; the disk ladder, memory ladder and admission are policy/7's,
    so the only difference from Policy7Controller is the CPU cap path."""
    name = "headway_v1215"

    def __init__(self, cfg=None, max_running=None, pool_priority="below_normal", window_s=1.0, profiles=None,
                 variant="adaptive"):
        self.profiles_in, self.variant = profiles, variant
        super().__init__(cfg, max_running, pool_priority, window_s)

    def reset(self):
        super().reset()
        self.rr = None
        self.applied = float(self.cfg["cpu"]["initial_cap_percent"])

    def _cap(self, w, ps):
        if self.rr is None or self.rr.reference.ncpu not in (None, w.ncpu):
            profiles = dict(self.profiles_in or {})
            profiles.setdefault(w.ncpu, default_headway_profile(w.ncpu))
            self.rr = RollingRelease(profiles, self.variant, self.cfg)
        pool = w.pool_cores if w.pool_cores is not None else 0.0
        busy = w.cpu_busy
        if busy is not None:  # keep hw.other's consistency check satisfiable under rounding of a mean
            pool = min(pool, w.ncpu * busy + 0.1)
        tick = SimpleNamespace(t=w.t, ncpu=w.ncpu, cpu_busy=busy, pool_cores=pool, mode="PROXY_OK",
                               available_gib=w.avail, headroom_gib=w.commit,
                               cap_recorded=self.applied, commit_fall=ps.commit_fall_gib_per_min,
                               level=self.experience, kind="probe" if self.experience else None)
        before = self.applied
        self.applied = float(self.rr.step(tick))
        if self.applied != before:
            self.events_pending.append({"kind": "headway_" + str(getattr(self.rr, "reason", "")), "target": "pool",
                                        "reason": f"rolling release {before:g} -> {self.applied:g}"})
        self.cap_state = replace(self.cap_state, cap=self.applied)
        return self.applied, self.cap_state

    def _admission_state(self):
        if self.rr is not None and self.rr.reference.base is not None:
            return self.rr.reference.base
        return self.cap_state


# ---- MR-Headway ------------------------------------------------------------------------------------------------

@dataclass
class MRConfig:
    """Every MR-Headway v2 threshold in one place (AI trial values; see the attribution at the top).
    v2 revisions respond to Iter 1 sim audit (#15) and real-host NVMe+DDR5 sweep (#20/#22)."""
    # collision lines: the foreground experience budgets (calibrate from the no-agent floor with from_floor)
    frame_budget_ms: float = 20.0             # frame interval p95 line (60 fps period 16.7 ms)
    frame_drop_budget_pct: float = 2.0
    disk_budget_ms: float = 50.0              # foreground cold-read p95 line (Guardian's disk warn_latency_ms)
    mem_touch_budget_ms: float = 2.0          # foreground page-touch p95 line
    # leading indicators (re-anchored against host_results_iter1.json NVMe/DDR5 & ledger_16core_summary.json)
    disk_queue_lo: float = 4.0
    disk_queue_hi: float = 24.0
    disk_lat_lo_ms: float = 4.0
    disk_lat_hi_ms: float = 30.0
    # 16-core ledger: stall share by Modified list size is 6.45% (<0.5 GiB), 16.2% (0.5-1), 36.8% (1-2), 54.5% (2-4);
    # host S2/S3 idle-to-load mod_peak was 0.53-0.65 GiB, S4 reached 1.38 GiB
    flush_floor_gib: float = 0.6              # dirty backlog that is no concern (above healthy baseline noise)
    flush_line_gib: float = 2.2               # projected dirty backlog where flush stalls become likely
    flush_horizon_s: float = 5.0              # dirty pages reach the disk 5-20 s after the write (Codex, 11-14)
    ram_target_gib: float = 6.0               # Stan keeps 6 GiB for himself (policy.memory)
    ram_span_gib: float = 4.0                 # pressure starts this far above the target
    commit_target_gib: float = 12.0           # MR capacity guard, distinct from the Job commit reserve
    commit_span_gib: float = 8.0
    mem_horizon_s: float = 10.0               # project RAM/commit this far along their slow slope
    mem_trend_window_s: float = 6.0           # ignore sub-second allocation steps when projecting RAM/commit
    mem_trend_min_points: int = 4
    mem_trend_min_span_s: float = 2.0
    hard_fault_lo_s: float = 200.0
    hard_fault_hi_s: float = 2000.0
    lead_s: float = 0.4                       # project foreground latency signals this far along their trend
    trend_window_s: float = 1.0
    decay_tau_s: float = 1.0                  # pressure rises at once and decays with this time constant
    # concurrency gate (v4: rw-split K_io_read/K_write + CUBIC concave-convex ramp + ssthresh)
    k_init: int = 3
    k_min: int = 1
    k_max: int = 8
    open_line: float = 0.5                    # headroom at or above: may widen the window
    close_line: float = 0.25                  # headroom under: narrow the window
    healthy_hold_s: float = 0.8               # fast recovery hold while K < ssthresh
    probe_hold_s: float = 2.8                 # base hold at ssthresh when borderline calm (CUBIC scales down if calm)
    cubic_calm_accel: float = 0.55            # v4: up to 55% shorter dwell at ssthresh when h == 1.0
    cubic_c: float = 0.4                      # v4: concave-convex acceleration away from w_max
    increase_spacing_s: float = 0.8
    decrease_cooldown_s: float = 1.0
    decrease_factor: float = 0.7              # RFC 9438 beta=0.7 (gentler than v2's 0.5; avoids slamming K=4 -> 1)
    io_write_min_mib_s: float = 15.0          # v4: minimum write MiB/s to consume a K_write / leaky-bucket slot
    mem_admit_spacing_s: float = 0.4          # v4: stagger mem_heavy admissions when h_mem < 0.85
    ram_admit_margin_gib: float = 1.0         # admit a mem task only if RAM stays this far above the target
    cpu_oversub: float = 1.5                  # work-conserving pure-CPU oversub when h_cpu is healthy (1.0 when tight)
    wake_shield_s: float = 1.0                # on fg_active False->True, pause new heavy admissions & cap K_mem
    # dispatch (fairness-bounded dual-queue: 1 SRPT : 1 FIFO, zero punitive footprint multiplier)
    ram_ref_gib: float = 1.0
    io_ref_mib_s: float = 50.0
    aging_tau_s: float = 2.0
    max_wait_s: float = 6.0                   # aged tier-0 bound (oldest first, then longest est_duration_s)
    mem_fair_wait_s: float = 1.5              # v4: promote waiting mem task when n_mem==0 & DDR5 is calm
    srpt_ratio: int = 2                       # every Nth admission is strict FIFO (2 = 1 SRPT : 1 FIFO; 1 = all FIFO)
    # reflex brake (smooth AIMD soft I/O valve + attributed CPU cap + bounded non-spurious mem yield)
    reflex_line: float = 0.15                 # headroom under: brake the heaviest offender on that channel
    release_line: float = 0.4
    release_hold_s: float = 0.8
    cpu_release_hold_s: float = 2.0           # longer hysteresis on CPU reflex stops true_pool bouncing
    escalate_s: float = 0.8
    pause_max_s: float = 2.0                  # RAM-shortage pause ceiling
    bw_pause_max_s: float = 0.35              # v7 (M2_duty_tune): DDR5 bandwidth-yield pause ceiling (duty 18.6% -> 8.0%)
    pause_cooldown_s: float = 2.0             # RAM-shortage cooldown
    bw_pause_cooldown_s: float = 4.0          # v7 (M2_duty_tune): DDR5 cooldown (longer yield spacing, RAM unchanged)
    io_rate_factor: float = 0.50              # initial soft cut (gentler than v1's 0.25)
    io_rate_cut_mult: float = 0.6             # further multiplicative cut if pressure persists
    io_rate_recover_mult: float = 1.5         # smooth AIMD step-open on recovery (eliminates bang-bang sawtooth)
    io_rate_floor_mib_s: float = 8.0
    io_rate_min_obs_mib_s: float = 20.0       # below this, use very_low priority only (no harsh cap on metadata/idle)
    cpu_cap_factor: float = 0.5
    min_agent_share: float = 0.5              # attribution guard aligned with policy.py's backoff_min_agent_share
    min_agent_cores: float = 0.5
    mem_breach_hold_s: float = 0.6            # v7: persist duration (seconds) before DDR5 pause (immediate on RAM shortage)
    mem_breach_min_samples: int = 2           # v8 (#16): at a 1 s tick one spike already spans the hold time above
    mem_min_cores: float = 0.05               # v8 (#17): a bandwidth brake needs a target that is using the CPU
    mem_breach_ticks: int = None              # deprecated alias (0.2s units); mapped to mem_breach_hold_s in __post_init__
    # telemetry
    stale_s: float = 3.0
    # ablation flags
    enable_concurrency_gate: bool = True
    enable_flush_predictor: bool = True
    enable_class_separation: bool = True
    enable_fast_reflex: bool = True
    enable_work_conserving_cpu: bool = True
    enable_srpt_dispatch: bool = True
    enable_leading_trend: bool = True
    enable_fair_dispatch: bool = True         # v2: dual-queue SRPT+FIFO (False restores v1 footprint-SRPT)
    enable_ssthresh: bool = True              # v3: congestion-ceiling memory (stops K_io/K_mem sawtooth)
    enable_rw_split: bool = True              # v4: split K_write / leaky-bucket flush gate from K_io_read
    enable_cubic_ramp: bool = True            # v4: concave-convex CUBIC dwell ramp around w_max
    enable_mem_fast_restart: bool = True      # v4: restart n_mem==0 when instantaneous DDR5 reading is calm
    enable_adaptive_mem_floor: bool = True    # BBR-style non-upward-drifting DDR5 floor estimator
    mem_floor_factor: float = 1.5             # effective budget = min(cap, max(default, factor * floor))
    mem_floor_window_s: float = 60.0          # rolling calm (n_mem==0) min-filter window
    mem_floor_cap_ms: float = 6.0             # safe ceiling (<= 3x default 2.0 ms)
    mem_floor_min_samples: int = 3            # calm n_mem==0 ticks required before raising above default
    recover_to_init_when_idle: bool = False   # live daemon: let narrowed gates recover to k_init when calm

    def __post_init__(self):
        if self.mem_breach_ticks is not None:
            self.mem_breach_hold_s = max(0.0, int(self.mem_breach_ticks) * 0.2)
            self.mem_breach_min_samples = min(self.mem_breach_min_samples, max(1, int(self.mem_breach_ticks)))

    @classmethod
    def from_floor(cls, frame_p95_ms=None, disk_p95_ms=None, mem_touch_p95_ms=None, factor=1.5, **kw):
        """Budgets as factor x the measured no-agent floor, anchored above healthy OS/NVMe/DDR5 noise floors
        so a fast idle read (e.g. 1.44 ms) never sets a 2.16 ms budget below normal traffic."""
        c = cls(**kw)
        if num(frame_p95_ms):
            c.frame_budget_ms = max(20.0, factor * frame_p95_ms)
        if num(disk_p95_ms):
            c.disk_budget_ms = max(10.0, factor * disk_p95_ms)
            c.disk_lat_lo_ms = max(4.0, 0.4 * c.disk_budget_ms)
            c.disk_lat_hi_ms = max(20.0, 2.0 * c.disk_budget_ms)
        if num(mem_touch_p95_ms):
            c.mem_touch_budget_ms = max(2.0, factor * mem_touch_p95_ms)
        return c


@dataclass
class _Gate:
    k: int
    last_inc: float = -math.inf
    last_dec: float = -math.inf
    healthy_since: float = None
    ssthresh: int = None                      # v3: last safe concurrency below an observed collision
    w_max: int = None                         # v4: concurrency immediately before the last congestion reduction


@dataclass
class _Brake:
    task_id: str
    channel: str
    step: int
    since: float
    paused_since: float = None
    rate: float = None
    pause_bound_s: float = None               # shorter bound for DDR5 bandwidth yields than RAM shortages
    cooldown_s: float = None                  # v4: per-brake cooldown (longer for DDR5 yields than RAM shortages)


class MRHeadwayController(Controller):
    """MR-Headway v4. Each tick: (1) headroom scores per channel from bounded leading indicators, (2) rw-split
    dynamic concurrency windows K_io_read / K_write / K_mem with CUBIC concave-convex ramp + fg wake-up shield,
    (3) class-separated fairness-bounded dual-queue dispatch (1 SRPT : 1 FIFO + staggered mem admission),
    (4) smooth AIMD soft I/O valve + attributed CPU reflex cap + bounded non-spurious DDR5/RAM pause."""
    name = "mr_headway"
    io_priority = memory_priority = "low"

    def __init__(self, config=None, cfg=None, max_running=None, pool_priority="below_normal", name=None):
        super().__init__(cfg, max_running)
        self.c = config or MRConfig()
        self.pool_priority = pool_priority
        if name:
            self.name = name
        self.reset()

    def reset(self):
        c = self.c
        self.press = dict.fromkeys(("cpu", "mem", "mem_capacity", "mem_bandwidth", "io", "flush"), 0.0)
        self.trends = {k: Trend(c.trend_window_s) for k in ("frame", "disk", "queue", "touch", "modified")}
        for k in ("avail", "commit"):
            self.trends[k] = Trend(c.mem_trend_window_s, c.mem_trend_min_points, c.mem_trend_min_span_s)
        self.gates = {"io": _Gate(c.k_init, ssthresh=c.k_max, w_max=c.k_max),
                      "write": _Gate(c.k_init, ssthresh=c.k_max, w_max=c.k_max),
                      "mem": _Gate(c.k_init, ssthresh=c.k_max, w_max=c.k_max)}
        self.brakes = {}           # task_id -> _Brake
        self.cooldown = {}         # task_id -> t until which it may not be paused again
        self.calm_since = {"io": None, "mem": None, "cpu": None}
        self.last_brake = {"io": -math.inf, "mem": -math.inf, "cpu": -math.inf}
        self.last_release = {"io": -math.inf, "mem": -math.inf, "cpu": -math.inf}
        self.last_mem_admit = -math.inf
        self.last_t = None
        self.stale_since = None
        self.last_modified = None
        self.prev_fg_active = None
        self.wake_shield_until = -math.inf
        self.mem_breach_s, self.mem_breach_n, self.mem_breach_probe_t = 0.0, 0, None
        self._mem_floor_samples = deque()
        self._mem_floor_est = None
        self._admit_idx = 0        # deterministic counter for 1 SRPT : 1 FIFO fair dispatch
        self._p7 = None if c.enable_work_conserving_cpu else Policy7Controller(self.cfg,
                                                                               pool_priority=self.pool_priority)

    # -- (1) scores --
    def _proj(self, key, t, v, lead, active_lo=None, max_delta=None):
        """Project v along its trend only when v is already in its watch zone (active_lo) and clamp the
        projected jump (max_delta) so a 1-tick noise blip from idle never fabricates a full collision."""
        tr = self.trends[key]
        tr.add(t, v)
        if v is None or not self.c.enable_leading_trend:
            return v
        if active_lo is not None and v < active_lo:
            return v
        sl = tr.slope()
        if sl is None:
            return v
        delta = sl * lead
        if max_delta is not None:
            delta = clamp(delta, -max_delta, max_delta)
        return v + delta

    def _update_mem_floor(self, s, n_mem):
        """BBR-style online DDR5 floor estimator: updates downward immediately on any fg_active reading
        (even while n_mem > 0), and tracks a rolling min-window ONLY on calm n_mem == 0 ticks without
        RAM/commit pressure so active memory contention can never drift the budget upward."""
        c = self.c
        if not c.enable_adaptive_mem_floor or not s.fg_active:
            return
        v = s.fg_mem_touch_p95_ms
        if v is None:
            return
        ram_short = s.avail_ram_gib is not None and s.avail_ram_gib < c.ram_target_gib + c.ram_admit_margin_gib
        commit_short = s.commit_headroom_gib is not None and s.commit_headroom_gib < c.commit_target_gib
        if self._mem_floor_est is not None and v < self._mem_floor_est:
            self._mem_floor_est = v
            self._mem_floor_samples.append((s.t, v))
            while self._mem_floor_samples and s.t - self._mem_floor_samples[0][0] > c.mem_floor_window_s:
                self._mem_floor_samples.popleft()
            return
        if n_mem == 0 and not ram_short and not commit_short:
            self._mem_floor_samples.append((s.t, v))
            while self._mem_floor_samples and s.t - self._mem_floor_samples[0][0] > c.mem_floor_window_s:
                self._mem_floor_samples.popleft()
            if len(self._mem_floor_samples) >= max(1, int(c.mem_floor_min_samples)):
                self._mem_floor_est = min(x for _, x in self._mem_floor_samples)

    def _effective_mem_budget(self):
        c = self.c
        if not c.enable_adaptive_mem_floor or self._mem_floor_est is None:
            return c.mem_touch_budget_ms
        cap = max(c.mem_touch_budget_ms, c.mem_floor_cap_ms)
        return min(cap, max(c.mem_touch_budget_ms, c.mem_floor_factor * self._mem_floor_est))

    def scores(self, s):
        """Instantaneous pressures 0..1 per channel (1 = at the collision line) from leading indicators."""
        c = self.c
        fg = s.fg_active
        frame_lo = FRAME_PERIOD_MS + 1.0
        disk_lo = 0.4 * c.disk_budget_ms
        eff_mem_budget = self._effective_mem_budget()
        touch_lo = 0.7 * eff_mem_budget
        frame = self._proj("frame", s.t, s.fg_frame_p95_ms if fg else None, c.lead_s,
                           active_lo=frame_lo - 1.0, max_delta=0.5 * max(1.0, c.frame_budget_ms - frame_lo))
        disk = self._proj("disk", s.t, s.fg_disk_p95_ms if fg else None, c.lead_s,
                          active_lo=0.75 * disk_lo, max_delta=0.5 * max(1.0, c.disk_budget_ms - disk_lo))
        touch = self._proj("touch", s.t, s.fg_mem_touch_p95_ms if fg else None, c.lead_s,
                           active_lo=0.8 * touch_lo, max_delta=0.5 * max(0.2, eff_mem_budget - touch_lo))
        queue = self._proj("queue", s.t, s.disk_queue, c.lead_s,
                           active_lo=0.5 * c.disk_queue_lo, max_delta=0.5 * (c.disk_queue_hi - c.disk_queue_lo))
        # RAM/commit trend: long window + watch zone (never extrapolate a 0.6 GiB startup step at 23 GiB free!)
        avail = self._proj("avail", s.t, s.avail_ram_gib, c.mem_horizon_s)
        commit = self._proj("commit", s.t, s.commit_headroom_gib, c.mem_horizon_s)
        if s.avail_ram_gib is not None and s.avail_ram_gib >= c.ram_target_gib + 2.0 * c.ram_span_gib:
            avail = s.avail_ram_gib
        elif avail is not None:
            avail = min(avail, s.avail_ram_gib)
        if s.commit_headroom_gib is not None and s.commit_headroom_gib >= c.commit_target_gib + 2.0 * c.commit_span_gib:
            commit = s.commit_headroom_gib
        elif commit is not None:
            commit = min(commit, s.commit_headroom_gib)
        if s.commit_fall_gib_per_min is not None and commit is not None:
            commit = min(commit, s.commit_headroom_gib - max(0.0, s.commit_fall_gib_per_min) * c.mem_horizon_s / 60)
        p_cpu = max(ramp(frame, frame_lo, c.frame_budget_ms),
                    ramp(s.fg_frame_drop_pct if fg else None, 0.25 * c.frame_drop_budget_pct, c.frame_drop_budget_pct))
        p_io = max(ramp(disk, disk_lo, c.disk_budget_ms),
                   ramp(queue, c.disk_queue_lo, c.disk_queue_hi),
                   ramp(s.disk_read_ms, c.disk_lat_lo_ms, c.disk_lat_hi_ms),
                   ramp(s.disk_write_ms, 2 * c.disk_lat_lo_ms, 2 * c.disk_lat_hi_ms))
        low_ram = avail is not None and avail < c.ram_target_gib + c.ram_span_gib
        capacity = max(
            ramp(None if avail is None else c.ram_target_gib + c.ram_span_gib - avail, 0.0, c.ram_span_gib),
            ramp(None if commit is None else c.commit_target_gib + c.commit_span_gib - commit, 0.0,
                 c.commit_span_gib),
            # Ignore cold reads and refaults of trimmed pages when RAM is plentiful.
            ramp(s.hard_faults_s, c.hard_fault_lo_s, c.hard_fault_hi_s) if low_ram else 0.0)
        # A latency proxy, not a hardware bandwidth counter. Keep the conservative
        # combined score for admission, backpressure and legacy consumers.
        bandwidth = ramp(touch, touch_lo, eff_mem_budget)
        rise = s.modified_rise_mib_s
        if rise is None and s.modified_gib is not None and self.last_modified is not None and s.dt > 0:
            rise = (s.modified_gib - self.last_modified) * 1024 / s.dt
        if s.modified_gib is not None:
            self.last_modified = s.modified_gib
        p_flush = 0.0
        if s.modified_gib is not None:
            pred = s.modified_gib + max(0.0, rise or 0.0) * c.flush_horizon_s / 1024
            p_flush = ramp(pred, c.flush_floor_gib, c.flush_line_gib)
        return {"cpu": p_cpu, "mem": max(capacity, bandwidth), "mem_capacity": capacity,
                "mem_bandwidth": bandwidth, "io": p_io, "flush": p_flush}

    def _smooth(self, raw, dt):
        k = math.exp(-dt / self.c.decay_tau_s) if self.c.decay_tau_s > 0 else 0.0
        for ch, p in raw.items():
            self.press[ch] = max(p, self.press[ch] * k)
        if not self.c.enable_flush_predictor:
            self.press["flush"] = 0.0

    def headroom(self):
        h = {f"h_{ch}": round(1.0 - p, 4) for ch, p in self.press.items()}
        h["h_io_eff"] = round(min(h["h_io"], h["h_flush"]), 4)
        return h

    # -- (2) gates --
    def _gate_hold(self, g, h):
        """Return (hold_s, spacing_s) using CUBIC concave-convex dwell around w_max when calm."""
        c = self.c
        at_ceil = c.enable_ssthresh and g.ssthresh is not None and g.k >= g.ssthresh
        if not at_ceil:
            return c.healthy_hold_s, c.increase_spacing_s, False
        if not c.enable_cubic_ramp:
            return c.probe_hold_s, c.probe_hold_s, True
        calm = clamp((h - c.open_line) / max(1e-6, 1.0 - c.open_line))
        w_max = g.w_max if g.w_max is not None else g.ssthresh
        dist = abs(g.k - w_max)
        base = c.probe_hold_s * (1.0 - c.cubic_calm_accel * calm)
        if g.k != g.ssthresh and dist >= 1:
            base = max(c.healthy_hold_s, base / (1.0 + c.cubic_c * calm * (dist ** 2)))
        return base, base, True

    def _gate_step(self, ch, h, running_n, t, waiting_n=1, allow_narrow=True):
        c, g = self.c, self.gates[ch]
        if h < c.close_line:
            if not allow_narrow:
                g.healthy_since = None
                return None
            g.healthy_since = None
            if (running_n > 0 or not c.enable_rw_split) and t - g.last_dec >= c.decrease_cooldown_s:
                if c.enable_ssthresh and running_n >= 2:
                    g.w_max = max(running_n, g.k)
                    safe = max(c.k_min, running_n - 1)
                    if h < c.reflex_line:
                        g.ssthresh = safe if g.ssthresh is None else min(g.ssthresh, safe)
                    else:
                        # Mild pressure: avoid ratcheting ssthresh down to 1 on a transient overlap
                        mild_safe = max(c.k_min, min(2, running_n), safe)
                        g.ssthresh = mild_safe if g.ssthresh is None else min(g.ssthresh, mild_safe)
                # Gentle -1 step (floor 2) on mild pressure above reflex_line; beta cut on real stall (< reflex_line)
                if c.enable_ssthresh and h >= c.reflex_line and g.k > max(c.k_min, 2):
                    new = max(c.k_min, 2, g.k - 1)
                else:
                    new = max(c.k_min, int(math.floor(min(g.k, max(running_n, c.k_min)) * c.decrease_factor)))
                if new < g.k:
                    g.k, g.last_dec = new, t
                    return {"kind": f"gate_{ch}_narrow", "target": ch,
                            "reason": f"h_{ch} {h:.2f}: K -> {new} (ssthresh={g.ssthresh})"}
            return None
        if h >= c.open_line:
            if g.healthy_since is None:
                g.healthy_since = t
            hold, spacing, at_ceil = self._gate_hold(g, h)
            can_widen = ((running_n >= g.k and waiting_n > 0 and g.k < c.k_max)
                         or (c.recover_to_init_when_idle and g.k < c.k_init))
            if t - g.healthy_since >= hold and t - g.last_inc >= spacing and can_widen:   # widen only under demand (or recover to k_init)
                g.k, g.last_inc = g.k + 1, t
                if at_ceil:
                    g.ssthresh = g.k
                    if g.w_max is not None and g.k > g.w_max:
                        g.w_max = g.k
                return {"kind": f"gate_{ch}_widen", "target": ch,
                        "reason": f"h_{ch} {h:.2f}: K -> {g.k}" + (" (probe)" if at_ceil else "")}
            return None
        g.healthy_since = None
        return None

    # -- (3) dispatch --
    def dispatch_key(self, x, now, use_fifo=False):
        """Lower sorts earlier. Tier 0 = aged past max_wait_s (oldest first, then longest est_duration_s so heavy
        starved tasks drain before short arrivals). Tier 1 = FIFO slot or weighted aged-SRPT slot (no punitive
        footprint multiplier; v1 fallback available via enable_fair_dispatch=False)."""
        c = self.c
        wait = max(0.0, now - x.enqueue_t)
        if wait >= c.max_wait_s:
            return (0, x.enqueue_t, -x.est_duration_s, x.task_id)
        if not c.enable_srpt_dispatch or use_fifo:
            return (1, x.enqueue_t, 0.0, x.task_id)
        if c.enable_fair_dispatch:
            base = x.remaining_s(now) / x.weight
            return (1, base / (1.0 + wait / c.aging_tau_s), x.enqueue_t, x.task_id)
        foot = 1.0 + x.ram_gib / c.ram_ref_gib + x.io_mib_s / c.io_ref_mib_s
        base = x.remaining_s(now) * foot / x.weight
        return (1, base / (1.0 + wait / c.aging_tau_s), x.enqueue_t, x.task_id)

    def _channels(self, x):
        rc = x.rclass if self.c.enable_class_separation else "mixed"   # ablation: one gate for every class
        if not self.c.enable_rw_split:
            return rc in IO_CHANNEL, rc in MEM_CHANNEL, rc
        uses_mem = rc in MEM_CHANNEL
        # Pure DDR5 streaming mem_heavy (near-zero disk I/O) bypasses K_io_read and K_write;
        # use max(estimate, observed) so throttled/starting tasks never migrate across buckets.
        uses_io = rc in IO_CHANNEL and not (rc == "mem_heavy" and max(x.io_mib_s, x.io()) < 1.0)
        return uses_io, uses_mem, rc

    def _io_split(self, x):
        """Return (uses_io_read, uses_write) for admission gating under rw_split.
        Classify by max(estimated write demand, observed write rate) so a throttled or starting
        writer never drops out of K_write into K_io_read and starves reads/metadata."""
        uses_io, _, _ = self._channels(x)
        if not self.c.enable_rw_split:
            return uses_io, False
        if not uses_io:
            return False, False
        write_env = max(x.io_mib_s * x.write_frac, x.writes())
        if write_env >= self.c.io_write_min_mib_s:
            return False, True
        return True, False

    def _pick_next(self, remaining_q, now, slot_idx):
        use_fifo = (self.c.enable_fair_dispatch and self.c.enable_srpt_dispatch
                    and self.c.srpt_ratio >= 1 and slot_idx % self.c.srpt_ratio == 0)
        return sorted(remaining_q, key=lambda x: self.dispatch_key(x, now, use_fifo=use_fifo))

    def _admit(self, s, running, queued, stale, h, raw=None):
        c, now = self.c, s.t
        room = math.inf if self.max_running is None else max(0, self.max_running - len(running))
        if stale or not queued or room <= 0:
            return [], {}
        if not c.enable_concurrency_gate:
            admit, rem = [], list(queued)
            while rem and len(admit) < room:
                picked = self._pick_next(rem, now, self._admit_idx)[0]
                admit.append(picked.task_id)
                rem.remove(picked)
                self._admit_idx += 1
            return admit, {}
        n_io_read = sum(1 for x in running if self._io_split(x)[0])
        n_write = sum(1 for x in running if self._io_split(x)[1])
        n_mem = sum(1 for x in running if self._channels(x)[1])
        cpu_used = sum(x.cores() for x in running if not self.brakes.get(x.task_id) or
                       self.brakes[x.task_id].paused_since is None)
        oversub = c.cpu_oversub if h["h_cpu"] >= c.open_line else 1.0
        cpu_slots = s.ncpu * oversub
        avail = s.avail_ram_gib
        pending = sum(max(0.0, x.ram_gib - (x.obs_ram_gib if x.obs_ram_gib is not None else x.ram_gib))
                      for x in running)
        severe_io = h["h_io"] < c.reflex_line
        severe_write = h["h_io_eff"] < c.reflex_line
        flush_tight = c.enable_rw_split and c.enable_flush_predictor and h["h_flush"] < c.close_line
        ram_short = avail is None or avail < c.ram_target_gib + c.ram_admit_margin_gib
        raw_mem_calm = (c.enable_mem_fast_restart and raw is not None and not ram_short
                        and (1.0 - raw.get("mem", 0.0)) >= c.close_line)
        severe_mem = h["h_mem"] < c.reflex_line
        shield_on = now < self.wake_shield_until
        k_io_read = self.gates["io"].k
        k_write = self.gates["write"].k if c.enable_rw_split else k_io_read
        k_mem = self.gates["mem"].k
        if not c.enable_rw_split:
            severe_io = h["h_io_eff"] < c.reflex_line
        admit, reserved, why = [], set(), {}
        rem = list(queued)
        while rem and len(admit) < room:
            ordered = self._pick_next(rem, now, self._admit_idx)
            # v4: when the memory slot sits empty and DDR5 is calm, prioritize a waiting mem task before SRPT io Flood
            if (c.enable_mem_fast_restart and n_mem == 0 and k_mem >= 1 and not ram_short
                    and (not severe_mem or raw_mem_calm)):
                mem_ready = [x for x in ordered if self._channels(x)[1]
                             and now - x.enqueue_t >= c.mem_fair_wait_s
                             and now - x.enqueue_t < c.max_wait_s]
                if mem_ready:
                    top_mem = max(mem_ready, key=lambda x: (now - x.enqueue_t, -self.dispatch_key(x, now)[1]))
                    ordered.remove(top_mem)
                    ordered.insert(0, top_mem)
            chosen = None
            why_iter = {}
            for x in ordered:
                uses_io_read, uses_write = self._io_split(x)
                _, uses_mem, rc = self._channels(x)
                starving = now - x.enqueue_t >= c.max_wait_s
                blocked = None
                if ((uses_io_read and "io" in reserved) or (uses_write and "write" in reserved)
                        or (uses_mem and "mem" in reserved) or "cpu" in reserved):
                    blocked = "reserved"
                elif shield_on and rc in ("cpu_heavy", "mem_heavy", "mixed") and not starving:
                    blocked = "wake_shield"
                elif uses_io_read and ((severe_io and not (starving and n_io_read == 0)) or n_io_read >= k_io_read):
                    blocked = "io"
                elif uses_write and ((severe_write and not (starving and n_write == 0))
                                     or (flush_tight and n_write >= 1 and not starving)
                                     or n_write >= k_write):
                    blocked = "io"
                elif uses_mem and ((severe_mem and not ((starving or raw_mem_calm) and n_mem == 0 and not ram_short))
                                   or n_mem >= k_mem):
                    blocked = "mem"
                elif uses_mem and h["h_mem"] < 0.85 and now - self.last_mem_admit < c.mem_admit_spacing_s and not starving:
                    blocked = "mem"
                elif uses_mem and (avail is None or
                                   avail - pending - x.ram_gib < c.ram_target_gib + c.ram_admit_margin_gib):
                    blocked = "mem"
                elif cpu_used > 0 and cpu_used + x.cpu_cores > cpu_slots + 1e-9:
                    blocked = "cpu"
                if blocked:
                    why_iter[x.task_id] = blocked
                    if starving and blocked in ("io", "mem", "cpu"):
                        if blocked == "io" and uses_write:
                            reserved.add("write")
                        else:
                            reserved.add(blocked)
                    continue
                chosen = x
                break
            why.update(why_iter)
            if chosen is None:
                break
            uses_io_read, uses_write = self._io_split(chosen)
            _, uses_mem, _ = self._channels(chosen)
            admit.append(chosen.task_id)
            rem.remove(chosen)
            why.pop(chosen.task_id, None)
            self._admit_idx += 1
            n_io_read += uses_io_read
            n_write += uses_write
            n_mem += uses_mem
            cpu_used += chosen.cpu_cores
            if uses_mem:
                pending += chosen.ram_gib
                self.last_mem_admit = now
        return admit, why

    # -- (4) reflex --
    def _offender_metric(self, ch, x, flush):
        if ch == "io":
            return x.writes() if flush else x.io()
        if ch == "mem":
            return x.ram()
        return x.cores()

    def _cpu_attributed(self, s):
        """True unless pool usage is too small (or too small a share of busy CPUs) for a CPU cap to help."""
        c = self.c
        if s.pool_cores is None:
            return True
        if s.pool_cores < c.min_agent_cores:
            return False
        if s.cpu_busy is not None:
            machine = s.machine_cpus or s.ncpu
            busy_cores = machine * s.cpu_busy
            if busy_cores > 0 and s.pool_cores < c.min_agent_share * busy_cores:
                return False
        return True

    def _mem_attributed(self, s):
        """True unless the pool hardly runs: memory traffic takes CPU time, so a pool under min_agent_cores is not
        the source. There is no share test as for the CPU: a core of streaming and a core of arithmetic count the
        same there, and on 12-22 that test would have dropped 85% of the live brakes."""
        return s.pool_cores is None or s.pool_cores >= self.c.min_agent_cores

    def _io_attributed(self, s):
        """True unless outside processes dominate I/O bytes (aligned with Policy 7 disk veto)."""
        if s.agent_io_share is None:
            return True
        return s.agent_io_share >= self.c.min_agent_share

    def _reflex(self, s, running, h, raw, dt=None):
        c, t, events = self.c, s.t, []
        eff_dt = min(s.dt if dt is None else dt, c.stale_s)
        by_id = {x.task_id: x for x in running}
        for tid in [k for k in self.brakes if k not in by_id]:       # finished tasks leave the brake list
            del self.brakes[tid]
        # bounded pauses: a pause never outlives its bound (anti-starvation); anchor cooldown to actual expiry
        for b in self.brakes.values():
            bound = b.pause_bound_s if b.pause_bound_s is not None else c.pause_max_s
            if b.paused_since is not None and t - b.paused_since >= bound:
                expire_t = b.paused_since + bound
                b.paused_since = None
                b.step = 1 if b.channel == "io" else 0
                cd = b.cooldown_s if b.cooldown_s is not None else c.pause_cooldown_s
                self.cooldown[b.task_id] = expire_t + cd
                events.append({"kind": "reflex_unpause", "target": b.task_id,
                               "reason": f"paused {bound:g} s, the bound"})
        for tid in [k for k, b in self.brakes.items() if b.step == 0 and b.paused_since is None]:
            del self.brakes[tid]
        if self.cooldown:
            self.cooldown = {k: v for k, v in self.cooldown.items() if v > t}
        if not c.enable_fast_reflex:
            return events
        flush_hot = c.enable_flush_predictor and h["h_flush"] < c.reflex_line   # match trig['io'] so raw dips don't flip offender to reader
        # persist check (seconds) on DDR5 bandwidth pauses; immediate on actual RAM/commit shortage
        ram_short = ((s.avail_ram_gib is not None and s.avail_ram_gib < c.ram_target_gib + c.ram_admit_margin_gib)
                     or (s.commit_headroom_gib is not None and s.commit_headroom_gib < c.commit_target_gib))
        bw = h["h_mem_bandwidth"]
        if bw < c.reflex_line:
            self.mem_breach_s += eff_dt
            # h fades over a second and a tick may reread the last answer: only a new answer over the line counts
            if 1.0 - raw["mem_bandwidth"] < c.reflex_line and (
                    s.fg_probe_t is None or s.fg_probe_t != self.mem_breach_probe_t):
                self.mem_breach_n += 1
                self.mem_breach_probe_t = s.fg_probe_t
        else:
            self.mem_breach_s, self.mem_breach_n, self.mem_breach_probe_t = 0.0, 0, None
        mem_trig = (ram_short and h["h_mem"] < c.reflex_line) or (
            bw < c.reflex_line and self.mem_breach_s + 1e-9 >= c.mem_breach_hold_s
            and self.mem_breach_n >= c.mem_breach_min_samples and self._mem_attributed(s))
        cpu_trig = h["h_cpu"] < c.reflex_line and self._cpu_attributed(s)
        io_trig = ((h["h_io"] < c.reflex_line or (c.enable_flush_predictor and h["h_flush"] < c.reflex_line))
                   and self._io_attributed(s))
        trig = {"io": io_trig, "mem": mem_trig, "cpu": cpu_trig}
        hval = {"io": h["h_io_eff"], "mem": h["h_mem"] if ram_short else bw, "cpu": h["h_cpu"]}
        members = {"io": lambda x: self._channels(x)[0] or x.io() > 0,
                   # short of RAM, the size of a sleeping session counts; for bandwidth only a running one can help
                   "mem": lambda x: ((self._channels(x)[1] or x.ram() >= c.ram_ref_gib)
                                     and (ram_short or x.cores() >= c.mem_min_cores)),
                   "cpu": lambda x: x.cores() > 0}
        for ch in ("mem", "io", "cpu"):
            mine = [b for b in self.brakes.values() if b.channel == ch]
            if trig[ch]:
                self.calm_since[ch] = None
                if t - self.last_brake[ch] < c.escalate_s:
                    continue
                severe = hval[ch] < 0.5 * c.reflex_line
                if ch == "io":
                    severe = h["h_io"] < 0.5 * c.reflex_line   # a predicted flush throttles, only a real stall pauses
                # brake the next unbraked offender BEFORE tightening an already-braked one (multi-writer flush safety)
                cands = [x for x in running if x.task_id not in self.brakes and members[ch](x)]
                if ch in ("mem", "cpu"):
                    cands = [x for x in cands if self.cooldown.get(x.task_id, -math.inf) <= t]
                x = max(cands, key=lambda x: (self._offender_metric(ch, x, flush_hot), x.task_id)) if cands else None
                if x is not None and self._offender_metric(ch, x, flush_hot) > 0:
                    if ch == "io":
                        # avoid choking tiny/starting tasks (e.g. metadata) to 2 MiB/s: priority first, rate cap when heavy
                        obs_io = x.io()
                        rate = (max(c.io_rate_floor_mib_s, c.io_rate_factor * obs_io)
                                if obs_io >= c.io_rate_min_obs_mib_s else None)
                        self.brakes[x.task_id] = _Brake(x.task_id, ch, 1, t, rate=rate)
                        why = "dirty backlog will flush" if flush_hot and h["h_io"] >= c.reflex_line else "SSD stall"
                        detail = f"very_low + {rate:.1f} MiB/s" if rate is not None else "very_low priority"
                        events.append({"kind": "reflex_io_throttle", "target": x.task_id,
                                       "reason": f"{why} (h_io {h['h_io']:.2f}, h_flush {h['h_flush']:.2f}): {detail}"})
                    elif ch == "mem":
                        trim = s.avail_ram_gib is not None and s.avail_ram_gib < c.ram_target_gib + c.ram_admit_margin_gib
                        bound = c.pause_max_s if ram_short else c.bw_pause_max_s
                        cd = c.pause_cooldown_s if ram_short else c.bw_pause_cooldown_s
                        self.brakes[x.task_id] = _Brake(x.task_id, ch, 1, t, paused_since=t,
                                                        rate=1.0 if trim else 0.0, pause_bound_s=bound, cooldown_s=cd)
                        cause = "capacity" if ram_short else "bandwidth"
                        signal = "h_mem_" + cause
                        events.append({"kind": "reflex_mem_pause", "target": x.task_id, "cause": cause,
                                       "reason": f"{signal} {h[signal]:.2f}: brief pause ({bound:g} s cap)" +
                                                 (f" + trim of {x.ram():.2f} GiB" if trim else "")})
                    else:
                        self.brakes[x.task_id] = _Brake(x.task_id, ch, 1, t)
                        events.append({"kind": "reflex_cpu_cap", "target": x.task_id,
                                       "reason": f"h_cpu {h['h_cpu']:.2f} despite low priority: cap the top CPU user"})
                    self.last_brake[ch] = t
                    continue
                # once every active offender is braked, smooth AIMD softens the rate cap further before pausing
                tight = [b for b in mine if ch == "io" and b.step == 1 and b.rate is not None
                         and b.rate > c.io_rate_floor_mib_s + 0.5 and t - b.since >= c.escalate_s
                         and not severe]
                if tight:
                    b = max(tight, key=lambda b: (self._offender_metric(ch, by_id[b.task_id], flush_hot), b.task_id))
                    new_rate = max(c.io_rate_floor_mib_s, b.rate * c.io_rate_cut_mult)
                    if new_rate < b.rate - 0.1:
                        b.rate, b.since = new_rate, t
                        self.last_brake[ch] = t
                        events.append({"kind": "reflex_io_tighten", "target": b.task_id,
                                       "reason": f"h_io_eff {hval[ch]:.2f}: soften rate -> {new_rate:.1f} MiB/s"})
                        continue
                # escalate an io brake to a pause while the stall is severe
                esc = [b for b in mine if ch == "io" and b.step == 1 and severe and t - b.since >= c.escalate_s
                       and self.cooldown.get(b.task_id, -math.inf) <= t]
                if esc:
                    b = max(esc, key=lambda b: (self._offender_metric(ch, by_id[b.task_id], flush_hot), b.task_id))
                    b.step, b.paused_since, b.since, b.pause_bound_s = 2, t, t, c.pause_max_s
                    self.last_brake[ch] = t
                    events.append({"kind": "reflex_io_pause", "target": b.task_id,
                                   "reason": f"h_io {hval[ch]:.2f} still severe after very_low + rate cap"})
            elif hval[ch] >= c.release_line:
                if self.calm_since[ch] is None:
                    self.calm_since[ch] = t
                rhold = c.cpu_release_hold_s if ch == "cpu" else c.release_hold_s
                if mine and t - self.calm_since[ch] >= rhold and t - self.last_release[ch] >= rhold:
                    b = max(mine, key=lambda b: (b.since, b.task_id))        # last braked first
                    if b.step == 2:
                        b.step, b.paused_since = 1, None
                        self.last_release[ch] = t
                        events.append({"kind": f"reflex_{ch}_release", "target": b.task_id,
                                       "reason": f"h {hval[ch]:.2f} >= {c.release_line:g} for {c.release_hold_s:g} s: unpause"})
                    elif ch == "io" and b.rate is not None:
                        tx = by_id[b.task_id]
                        ref = max(tx.io_mib_s, tx.io(), c.io_rate_min_obs_mib_s)
                        next_rate = b.rate * c.io_rate_recover_mult
                        if next_rate < 0.85 * ref:
                            b.rate = next_rate
                            self.last_release[ch] = t
                            events.append({"kind": "reflex_io_relax", "target": b.task_id,
                                           "reason": f"h {hval[ch]:.2f}: AIMD ramp -> {next_rate:.1f} MiB/s"})
                        else:
                            del self.brakes[b.task_id]
                            self.last_release[ch] = t
                            events.append({"kind": f"reflex_{ch}_release", "target": b.task_id,
                                           "reason": f"h {hval[ch]:.2f} >= {c.release_line:g} for {c.release_hold_s:g} s"})
                    else:
                        del self.brakes[b.task_id]
                        self.last_release[ch] = t
                        events.append({"kind": f"reflex_{ch}_release", "target": b.task_id,
                                       "reason": f"h {hval[ch]:.2f} >= {c.release_line:g} for {c.release_hold_s:g} s"})
            else:
                self.calm_since[ch] = None
        return events

    def _actions(self, running, t):
        out = {}
        c = self.c
        for x in running:
            b = self.brakes.get(x.task_id)
            a = TaskAction()
            if b:
                if b.channel == "io":
                    a.io_priority, a.io_rate_mib_s = "very_low", b.rate
                    a.paused = b.step >= 2 and b.paused_since is not None
                    if a.paused:
                        a.pause_until = b.paused_since + (b.pause_bound_s if b.pause_bound_s is not None else c.pause_max_s)
                    a.reason = "reflex io" + (" pause" if a.paused else " throttle")
                elif b.channel == "mem":
                    a.paused = b.paused_since is not None
                    if a.paused:
                        a.pause_until = b.paused_since + (b.pause_bound_s if b.pause_bound_s is not None else c.pause_max_s)
                    a.trim = b.since == t and bool(b.rate)     # trim only returns RAM: only when RAM is short
                    a.reason = "reflex mem pause"
                else:
                    a.cpu_cap_pct = None
                    cores = max(0.05, c.cpu_cap_factor * x.cores())
                    a.cpu_cap_pct = round(100.0 * cores / max(1, self._ncpu), 2)
                    a.reason = "reflex cpu cap"
            out[x.task_id] = a
        return out

    def step(self, sample, running, queued):
        c = self.c
        s = sample.clean()
        self._ncpu = s.ncpu
        running = [x.norm() for x in running]
        queued = [x.norm() for x in queued]
        dt = s.dt if self.last_t is None or s.t <= self.last_t else min(s.dt, s.t - self.last_t) or s.dt
        self.last_t = s.t
        if self.prev_fg_active is False and s.fg_active and c.wake_shield_s > 0:
            self.wake_shield_until = s.t + c.wake_shield_s
            if c.enable_concurrency_gate:
                mg = self.gates["mem"]
                safe_k = mg.ssthresh if (c.enable_ssthresh and mg.ssthresh is not None and mg.ssthresh < c.k_max) else c.k_min
                if mg.k > safe_k:
                    mg.k = safe_k
                mg.healthy_since = None
        self.prev_fg_active = s.fg_active
        notes = []
        core_missing = s.cpu_busy is None or s.avail_ram_gib is None
        if core_missing:
            self.stale_since = s.t if self.stale_since is None else self.stale_since
        else:
            self.stale_since = None
        stale = self.stale_since is not None and s.t - self.stale_since >= c.stale_s
        n_mem = sum(1 for x in running if self._channels(x)[1])
        self._update_mem_floor(s, n_mem)
        raw = self.scores(s)
        self._smooth(raw, dt)
        h = self.headroom()
        events = []
        n_io_read = sum(1 for x in running if self._io_split(x)[0])
        n_write = sum(1 for x in running if self._io_split(x)[1])
        w_io_read = sum(1 for x in queued if self._io_split(x)[0])
        w_write = sum(1 for x in queued if self._io_split(x)[1])
        w_mem = sum(1 for x in queued if self._channels(x)[1])
        if c.enable_concurrency_gate and not stale:
            if c.enable_rw_split:
                gate_jobs = (("io", h["h_io"], n_io_read, w_io_read),
                             ("write", h["h_io_eff"], n_write, w_write),
                             ("mem", h["h_mem"], n_mem, w_mem))
            else:
                gate_jobs = (("io", h["h_io_eff"], n_io_read, w_io_read),
                             ("mem", h["h_mem"], n_mem, w_mem))
            io_attr = self._io_attributed(s)
            for ch, hv, n, w in gate_jobs:
                e = self._gate_step(ch, hv, n, s.t, w, allow_narrow=(io_attr if ch in ("io", "write") else True))
                if e:
                    events.append(e)
        events += self._reflex(s, running, h, raw, dt=dt)
        admit, why = self._admit(s, running, queued, stale, h, raw=raw)
        if stale:
            notes.append(f"core telemetry missing {s.t - self.stale_since:.1f} s: no new admissions")
        cap = None
        if self._p7 is not None:
            cap = self._p7.step(sample, running, []).pool_cap_pct
        oversub = c.cpu_oversub if h["h_cpu"] >= c.open_line else 1.0
        if c.enable_rw_split:
            if n_io_read > 0 and n_write == 0:
                k_io_eff, ss_io_eff = self.gates["io"].k, self.gates["io"].ssthresh
            elif n_write > 0 and n_io_read == 0:
                k_io_eff, ss_io_eff = self.gates["write"].k, self.gates["write"].ssthresh
            else:
                k_io_eff = min(self.gates["io"].k, self.gates["write"].k)
                ss_io_eff = (min(self.gates["io"].ssthresh, self.gates["write"].ssthresh)
                             if self.gates["io"].ssthresh is not None and self.gates["write"].ssthresh is not None
                             else self.gates["io"].ssthresh)
        else:
            k_io_eff, ss_io_eff = self.gates["io"].k, self.gates["io"].ssthresh
        d = Decision(self.name, s.t, cap, self.pool_priority, self.io_priority, self.memory_priority, not stale,
                     admit, self._actions(running, s.t),
                     scores={**h, "raw": {k: round(v, 4) for k, v in raw.items()},
                             "mem_bandwidth_observed": s.fg_active and s.fg_mem_touch_p95_ms is not None,
                             "mem_budget_ms": round(self._effective_mem_budget(), 4),
                             "mem_floor_ms": (round(self._mem_floor_est, 4)
                                              if self._mem_floor_est is not None else None)},
                     limits={"K_io": k_io_eff, "K_io_read": self.gates["io"].k,
                             "K_write": self.gates["write"].k if c.enable_rw_split else k_io_eff,
                             "K_mem": self.gates["mem"].k,
                             "ssthresh_io": ss_io_eff, "ssthresh_io_read": self.gates["io"].ssthresh,
                             "ssthresh_write": self.gates["write"].ssthresh if c.enable_rw_split else ss_io_eff,
                             "ssthresh_mem": self.gates["mem"].ssthresh,
                             "cpu_slots": s.ncpu * oversub, "running_io": n_io_read + n_write,
                             "running_io_read": n_io_read, "running_write": n_write, "running_mem": n_mem,
                             "wake_shield": s.t < self.wake_shield_until, "blocked": why},
                     events=events, notes=notes)
        return d


CONTROLLERS = {
    "uncontrolled": UncontrolledController,
    "priority_only": PriorityOnlyController,
    "guardian_policy7": Policy7Controller,
    "headway_v1215": HeadwayV1215Controller,
    "mr_headway": MRHeadwayController,
}


def make_controller(arm, **kw):
    """Build an arm by name; mr_headway takes config=MRConfig(...) (ablation flags live there)."""
    if arm not in CONTROLLERS:
        raise ValueError(f"unknown arm {arm!r}; one of {', '.join(CONTROLLERS)}")
    return CONTROLLERS[arm](**kw)


ABLATIONS = {
    "no_gate": {"enable_concurrency_gate": False},
    "no_flush": {"enable_flush_predictor": False},
    "no_class_sep": {"enable_class_separation": False},
    "no_reflex": {"enable_fast_reflex": False},
    "no_work_conserving": {"enable_work_conserving_cpu": False},
    "no_srpt": {"enable_srpt_dispatch": False},
    "no_trend": {"enable_leading_trend": False},
    "no_fair": {"enable_fair_dispatch": False},
    "no_rw_split": {"enable_rw_split": False},
    "no_ssthresh": {"enable_ssthresh": False},
    "no_cubic_ramp": {"enable_cubic_ramp": False},
    "no_mem_fast_restart": {"enable_mem_fast_restart": False},
}


def make_ablation(name, base=None, **kw):
    if name == "mr_full":
        return MRHeadwayController(config=base or MRConfig(), name="mr_headway:mr_full", **kw)
    cfg = replace(base or MRConfig(), **ABLATIONS[name])
    return MRHeadwayController(config=cfg, name=f"mr_headway:{name}", **kw)
