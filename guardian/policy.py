"""Pure decision logic for the Guardian: no Win32 calls and no clock.

Every input arrives as plain values (time included), so a recorded run can be replayed tick by tick.
The daemon applies the returned decisions and records them; nothing here touches a process.

Measurements this policy relies on (audits/20261013-session-control/poc/exp, 2026-10-13, Ryzen 5 7500F,
12 logical CPUs, build 26340.9616). Observations first; the inference is marked as such.
  E10 Windows WEIGHT_BASED on two sibling jobs, same worker, 3 rounds of 5/5, 8/2, 2/8:
      parent quota is the limit (2-core hard cap, 6 CPUs about half idle): share of A 0.48-0.50 for every
      setting, no measurable difference. Processors are the limit (2 CPUs 100% busy, no cap): the order
      8/2 > 5/5 > 2/8 held in all 3 rounds, but the 5/5 baseline itself moved between 0.27 and 0.44.
      Inference: WEIGHT_BASED acts when runnable threads compete for processors, not on how a parent's
      hard-cap quota is split. Guardian's pool always runs under a parent hard cap, which is the first case.
  E8b per-session hard caps relative to the parent landed on target (2.44 / 0.65 for 2.4 / 0.6).
  E9  a below_normal pool kept a 60 fps foreground task at baseline (0% dropped, p95 3.5 ms) while the pool
      still used 3.75 of 4 CPUs; with no control the same task dropped 6.5% of frames.
So: session importance = Guardian allocation weights turned into per-session hard caps (weighted max-min),
chosen because a hard cap is predictable and can be read back, and because native weights showed no effect
under the parent cap Guardian needs. Foreground protection = pool priority below_normal plus the dynamic
parent cap. A cap is a ceiling: it does not promise the session that much CPU.
"""
import json
import math
import statistics
from dataclasses import dataclass, field, replace

POLICY_VERSION = "guardian-policy/7"

DEFAULTS = {
    "cpu": {
        "initial_cap_percent": 50,
        "minimum_cap_percent": 10,
        "maximum_cap_percent": 95,          # Stan: agents may use up to 95% of the machine
        "decrease_factor": 0.8,
        "increase_step_percentage_points": 5,
        "healthy_before_increase_seconds": 20,
        "increase_spacing_seconds": 10,
        "decrease_cooldown_seconds": 3,
        # R1 (2026-10-17). None turns a rule off and gives the controller of 10-13.
        "backoff_idle_cores": None,              # degraded while this many CPUs sit idle: not contention, cap held
        "recover_idle_cores": None,              # this many idle CPUs allow the faster recovery below
        # 2026-11-14: degraded while the agents hold under this share of the busy CPUs, so the load is someone
        # else's and a lower agent cap cannot help: cap held. None turns it off. See cap_step
        "backoff_min_agent_share": 0.5,
        "recover_idle_wait_seconds": 5,          # healthy seconds before a faster recovery step
        "recover_idle_share": 0.5,               # a faster step hands the agents this share of the idle CPUs
        "no_experience_probe_max_percent": 50,   # doc rule when nothing measures the foreground
        "proxy_probe_max_percent": 95,           # scheduler probe healthy and pool below_normal (E9)
        "demand_fraction_for_increase": 0.8,
        "memory_alarm_cap_percent": 20,
        "stale_cap_percent": 50,
        "pool_priority": "below_normal",
        "allocation_weights": {"focus": 8, "normal": 5, "batch": 2},
        "contention_fraction": 0.85,
        "relax_after_ticks": 2,
        "min_session_cores": 0.05,
        "agent_cpu_low_cores": 0.5,
    },
    "memory": {
        "physical_available_target_gib": 6,      # Stan keeps 6 GiB for himself
        "physical_admission_margin_gib": 2,
        "commit_headroom_target_gib": 4,
        "commit_admission_margin_gib": 1,
        "job_commit_hard_limit_gib": None,       # R2: AllAgents' job memory limit; past it allocations fail
        "exploration_reservation_gib": 0.5,
        "agent_memory_priority": "low",          # agents' pages leave RAM's standby list before Stan's
        "agent_memory_budget_gib": None,         # R2: the agents' private commit together; None = only Stan's 6 GiB
        "pressure_trim": True,                   # under pressure, first take the agents' pages out of RAM
        "pressure_trim_spacing_seconds": 30,     # a process is trimmed at most this often
        "pressure_pause": False,                 # then pause the session holding the most memory
        "pressure_pause_after_seconds": 20,      # how long pressure lasts before that pause
        "pressure_release_margin_gib": 1,        # pressure ends this far inside the line
        # commit fall rate (2026-10-23), defaults from a replay of main's samples 10-19 to 10-23, see docs/guardian.md
        "commit_fall_window_seconds": 120,       # commit headroom readings the fall rate looks at (commit_fall_rate)
        "commit_fall_alarm_gib_per_min": 2,      # falling this fast and full within the minutes below: the memory
        "commit_fall_alarm_minutes_left": 5,     # alarm, as for low commit; None turns it off
        "commit_fall_hold_gib_per_min": 1,       # while it falls this fast the cap does not rise; None turns it off
        "commit_fall_quiet_seconds": 60,         # the alarm stays on until the fall stays under the hold rate this long
        "commit_fall_release_headroom_gib": 45,  # or headroom is back at this; None: only the quiet time ends it
        "desktop_commit_limit_gib": None,        # job memory limit on each desktop job; past it allocations fail
        # commit reserve (2026-10-24), see reserve_step and docs/guardian.md: AllAgents and each desktop and nested job
        # may grow only into the commit headroom above this; None turns it off
        "commit_reserve_gib": 12,
        # its limits are held only while the headroom above the reserve is under this, and lifted once it is back at
        # this plus RESERVE_LIFT_GIB (reserve_engaged); None holds them all the time, as guardian-policy/4 did
        "commit_reserve_engage_gib": 7.5,
        # session floor (2026-12-23): inside the reserve a session's job may still grow up to this size, while the
        # headroom is over commit_headroom_target_gib (floor_room); None: held at its commit, as before
        "session_commit_floor_gib": 2,
    },
    "io": {
        "agent_io_priority": "low",              # Stan's disk reads and writes go first
    },
    # disk stalls (2026-11-17), defaults from the night of 11-14, see disk_window_level, disk_step and docs/guardian.md
    "disk": {
        "warn_latency_ms": 50,                   # a read or a write this slow on average: warn
        "severe_latency_ms": 200,                # a read this slow on average: severe, with severe_min_reads reads
        "severe_min_reads": 5,                   # one slow read in a quiet second is no severe stall
        "min_reads_per_second": 1,               # fewer reads: the window is no evidence either way
        "busy_percent": 95,                      # this busy with this many I/Os queued: warn too
        "busy_queue": 32,
        "level_seconds": 3,                      # windows older than this count for nothing (disk_experience)
        "backoff_min_agent_share": 0.5,          # the agents' share of all I/O bytes over share_seconds; under it
        "share_seconds": 30,                     # the stall is someone else's and nothing is done. None turns it off
        "relief_latency_ms": 10,                 # one step back once reads stay under this for relief_seconds
        "relief_seconds": 30,
        "step_seconds": 10,                      # a further step waits this long after the one before
        "throttle": True,                        # step 1: very_low I/O priority for the heaviest session's processes
        "rate_cap_iops": None,                   # step 2: an I/O rate cap on that session's own job; None: off
        "pause": False,                          # step 3: pause that session, after pause_after_seconds of the stall
        "pause_after_seconds": 20,
    },
    "observation": {
        "sample_interval_ms": 1000,
        "stale_core_sample_seconds": 3,
        "probe_warning_lag_ms": 10,
        "probe_warning_drop_percent": 2.0,     # one dropped frame in a 60-frame window is idle noise (measured)
        "probe_severe_lag_ms": 200,
        "media_window_seconds": 10,
        "media_minimum_frame_count": 120,
        "media_drop_warning_fraction": 0.01,
        "sensor_valid_seconds": 5,
        "census_interval_seconds": 10,           # how often the process census counts the desktop jobs and the apps
        "census_floor_processes": 50,            # a job or app smaller than this stays out of the ledger row
        "census_alert_processes": 500,           # one decision when a job or app reaches this many processes
    },
    "queue": {
        "order": "class_fifo",                   # R3: one of QUEUE_ORDERS, see queue_order
        "default_run_seconds": 60,               # expected length of a command that has no finished run yet
        "exempt_minutes": 60,                    # how long Stan's exemption lasts when he names no time
    },
    "unknown_work": {
        "maximum_simultaneous_launch_observations": 2,
        "launch_spacing_ms": 500,
        "initial_observation_seconds": 2,
    },
    "ledger": {
        "archive_days": 90,                      # samples older than a day are kept this long in packed minutes
    },
    "safety": {
        "auto_kill_user_work": False,
        "auto_suspend_user_work": False,
        "kill_interactive_jobs_on_last_handle_close": False,
        "desktop_process_limit": 1000,           # active processes a desktop job may hold; past it new ones fail to
        #                                          start and nothing running ends. None turns it off
    },
}

# number slots with a range, by key path; check_over refuses a value outside it
NULLABLE = ("memory.commit_fall_alarm_gib_per_min", "memory.commit_fall_hold_gib_per_min",
            "memory.commit_fall_release_headroom_gib", "memory.commit_reserve_gib", "memory.commit_reserve_engage_gib",
            "memory.session_commit_floor_gib", "safety.desktop_process_limit", "cpu.backoff_min_agent_share",
            "disk.backoff_min_agent_share")  # a number by default, null: rule off
ABOVE_ZERO = ("ledger.archive_days", "memory.commit_fall_alarm_gib_per_min", "memory.commit_fall_alarm_minutes_left",
              "memory.commit_fall_hold_gib_per_min", "memory.commit_fall_release_headroom_gib",
              "memory.desktop_commit_limit_gib", "memory.commit_reserve_gib", "memory.commit_reserve_engage_gib",
              "memory.session_commit_floor_gib",
              "observation.census_floor_processes", "observation.census_alert_processes", "safety.desktop_process_limit",
              "cpu.backoff_min_agent_share", "disk.warn_latency_ms", "disk.severe_latency_ms", "disk.severe_min_reads",
              "disk.min_reads_per_second", "disk.busy_percent", "disk.busy_queue", "disk.level_seconds",
              "disk.backoff_min_agent_share", "disk.share_seconds", "disk.relief_latency_ms", "disk.rate_cap_iops")
AT_LEAST = {"memory.commit_fall_window_seconds": 40,  # four blocks of FALL_BLOCK_SECONDS
            "memory.commit_fall_quiet_seconds": 0, "observation.census_interval_seconds": 1,
            "disk.relief_seconds": 0, "disk.step_seconds": 0, "disk.pause_after_seconds": 0}
DISK_SECONDS = ("disk.level_seconds", "disk.share_seconds", "disk.relief_seconds", "disk.step_seconds",
                "disk.pause_after_seconds")
# every storm guard number has a ceiling: a window of 1e9 s would keep every headroom reading for good, and a census
# interval past threading.TIMEOUT_MAX (49.7 days) makes the census thread's wait raise OverflowError
AT_MOST = {"cpu.backoff_min_agent_share": 1, "memory.desktop_commit_limit_gib": 1024, "memory.commit_reserve_gib": 1024,
           "memory.commit_reserve_engage_gib": 1024, "memory.session_commit_floor_gib": 1024,
           "memory.commit_fall_window_seconds": 3600,
           "memory.commit_fall_quiet_seconds": 3600, "memory.commit_fall_alarm_gib_per_min": 1024,
           "memory.commit_fall_hold_gib_per_min": 1024, "memory.commit_fall_alarm_minutes_left": 1440,
           "memory.commit_fall_release_headroom_gib": 1024, "observation.census_interval_seconds": 3600,
           "observation.census_floor_processes": 2**32 - 1, "observation.census_alert_processes": 2**32 - 1,
           "safety.desktop_process_limit": 2**32 - 1,  # the counts as a DWORD
           "disk.backoff_min_agent_share": 1, "disk.busy_percent": 100, "disk.warn_latency_ms": 60000,
           "disk.severe_latency_ms": 60000, "disk.relief_latency_ms": 60000, "disk.min_reads_per_second": 1e6,
           "disk.severe_min_reads": 1e6, "disk.busy_queue": 1e6, "disk.rate_cap_iops": 2**31 - 1,
           **{k: 3600 for k in DISK_SECONDS}}  # a window of hours would keep every reading for good
WHOLE = ("observation.census_floor_processes", "observation.census_alert_processes", "safety.desktop_process_limit",
         "disk.rate_cap_iops")


def merged(base, over):
    out = {k: (dict(v) if isinstance(v, dict) else v) for k, v in base.items()}
    for k, v in (over or {}).items():
        out[k] = merged(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def finite(v):
    """math.isfinite for a JSON number: an int too large for a float (a 400-digit one) is not finite either, since
    the policy turns it into a float."""
    try:
        return math.isfinite(v)
    except OverflowError:
        return False


def check_over(over, base=None, path=""):
    """Raise ValueError naming the key path unless `over` (a --policy file) only uses keys of DEFAULTS with values the
    daemon can apply: sections stay objects, a number stays a finite number, a None default (a rule or limit that is
    off) takes a finite number or null, a bool stays a bool, and a string stays in its allowed set. Returns `over`."""
    from . import winjob as wj  # only its name tables; this module stays free of Win32 calls
    choices = {"cpu.pool_priority": ("below_normal", "normal"), "io.agent_io_priority": tuple(wj.IO_PRIORITY),
               "memory.agent_memory_priority": tuple(wj.MEMORY_PRIORITY), "queue.order": QUEUE_ORDERS}
    base = DEFAULTS if base is None else base
    if not isinstance(over, dict):
        raise ValueError(f"{path} must be an object" if path else "the file must hold a JSON object")
    for k, v in over.items():
        where = f"{path}.{k}" if path else k
        if k not in base:
            raise ValueError(f"{where}: unknown key")
        d = base[k]
        number = isinstance(v, (int, float)) and not isinstance(v, bool)
        if isinstance(d, dict):
            check_over(v, d, where)
        elif isinstance(d, bool):
            if not isinstance(v, bool):
                raise ValueError(f"{where} must be true or false, not {json.dumps(v)}")
        elif (d is None or isinstance(d, (int, float))) and number and not finite(v):
            # json.loads takes NaN, Infinity and -Infinity, and 1e400 turns into inf; NaN passes every comparison
            # (a NaN weight is not <= 0), so a number slot takes only finite numbers
            raise ValueError(f"{where} must be a finite number, not {json.dumps(v)}")
        elif d is None or isinstance(d, (int, float)):
            nullable = d is None or where in NULLABLE
            if not number:
                if v is None and nullable:
                    continue
                raise ValueError(f"{where} must be a number{' or null' if nullable else ''}, not {json.dumps(v)}")
            if (path == "cpu.allocation_weights" or where in ABOVE_ZERO) and v <= 0:
                raise ValueError(f"{where} must be more than 0")
            if where in AT_LEAST and v < AT_LEAST[where]:
                raise ValueError(f"{where} must be at least {AT_LEAST[where]}")
            if where in WHOLE and v != int(v):
                raise ValueError(f"{where} must be a whole number, not {json.dumps(v)}")
            if where in AT_MOST and v > AT_MOST[where]:
                raise ValueError(f"{where} must be at most {AT_MOST[where]}")
        elif not isinstance(v, str) or (where in choices and v not in choices[where]):
            raise ValueError(f"{where} must be " + (f"one of {', '.join(choices[where])}" if where in choices else
                                                    "a string") + f", not {json.dumps(v)}")
    return over


# ---- experience: turn sensor windows into ok / warn / degraded / severe ------------------------------

def probe_window_level(window, obs):
    """One second of the scheduler probe: {'lag_p95_ms', 'lag_max_ms', 'drop_pct', 'frames'}."""
    if not window or not window.get("frames"):
        return None
    if window["lag_max_ms"] >= obs["probe_severe_lag_ms"]:
        return "severe"
    if window["lag_p95_ms"] > obs["probe_warning_lag_ms"] or window["drop_pct"] > obs["probe_warning_drop_percent"]:
        return "warn"
    return "ok"


def media_window_level(window, obs):
    """A browser companion window: deltas of droppedVideoFrames and totalVideoFrames over a playing interval.
    Reset counters, seeking, paused or background playback and short windows are not evidence either way."""
    if not window or window.get("state") != "playing" or window.get("reset"):
        return None
    total, dropped = window.get("d_total", 0), window.get("d_dropped", 0)
    if window.get("seconds", 0) < obs["media_window_seconds"] or total < obs["media_minimum_frame_count"]:
        return None
    return "warn" if dropped / total > obs["media_drop_warning_fraction"] else "ok"


def sustained(levels):
    """2 of the last 3 valid windows over the line = degraded; any severe window = severe."""
    recent = [x for x in levels if x][-3:]
    if any(x == "severe" for x in recent[-1:]):
        return "severe"
    if sum(1 for x in recent if x in ("warn", "severe")) >= 2:
        return "degraded"
    return "ok" if recent else None


# ---- the parent cap ------------------------------------------------------------------------------

@dataclass
class Sample:
    t: float
    age_s: float
    cpu_busy: float = None            # whole machine, 0..1
    pool_cores: float = None          # AllAgents usage over the last tick
    available_gib: float = None
    commit_headroom_gib: float = None
    commit_fall_gib_per_min: float = None  # commit_fall_rate over the last readings; None = too few
    experience: str = None            # ok | degraded | severe | None (no valid sensor)
    experience_kind: str = None       # media | probe | injected
    pool_priority: str = "below_normal"
    ncpu: int = 12                    # CPUs open to agents
    machine_cpus: int = None          # every logical CPU; None = ncpu


@dataclass
class CapState:
    cap: float
    last_decrease: float = -math.inf
    last_increase: float = -math.inf
    healthy_since: float = None
    mode: str = "UNKNOWN"
    admission_open: bool = True
    admission_reason: str = ""
    notes: list = field(default_factory=list)
    fall_alarm_at: float = None       # t the commit fall alarm last fired, while it stays on; None = off
    fall_quiet_since: float = None    # t the fall went under the hold rate, while the alarm stays on; None = not quiet


def max_allowed(sample, cfg):
    c = cfg["cpu"]
    if sample.experience_kind == "media" and sample.experience == "ok":
        return c["maximum_cap_percent"]
    if sample.experience_kind == "probe" and sample.experience == "ok" and sample.pool_priority == "below_normal":
        return min(c["maximum_cap_percent"], c["proxy_probe_max_percent"])
    return min(c["maximum_cap_percent"], c["no_experience_probe_max_percent"])


FALL_BLOCK_SECONDS = 10


def commit_fall_rate(readings, window_s, block_s=FALL_BLOCK_SECONDS):
    """How fast commit headroom falls, in GiB/min (negative while it rises), from (monotonic t, headroom GiB) readings
    in time order; only those within window_s of the newest count. The window is cut into blocks of block_s counted
    back from the newest reading, each block is its median (t, headroom), and the rate is the median of the fall
    rates between neighbouring blocks: one odd reading moves no block, and a step over in 20 or 30 s moves only two
    or three of the twelve neighbour rates, while a fall that lasts the window moves them all. A mean slope read those
    steps (12 GiB taken in seconds, then flat for minutes; about twelve a week on main) as 6 GiB/min. None until the
    readings span half the window over at least four blocks."""
    if not readings:
        return None
    newest = readings[-1][0]
    blocks = {}
    for t, h in readings:
        if t >= newest - window_s:
            blocks.setdefault(int((newest - t) // block_s), []).append((t, h))
    if len(blocks) < 4 or newest - min(min(b)[0] for b in blocks.values()) < window_s / 2:
        return None
    meds = [(statistics.median(t for t, _ in blocks[k]), statistics.median(h for _, h in blocks[k]))
            for k in sorted(blocks, reverse=True)]  # oldest first
    rates = [(a[1] - b[1]) / (b[0] - a[0]) * 60 for a, b in zip(meds, meds[1:]) if b[0] > a[0]]
    return statistics.median(rates) if rates else None


def cap_step(state, s, cfg):
    """One control tick. Returns (new_state, decision or None). decision = dict(kind, before, after, reason)."""
    c, m, o = cfg["cpu"], cfg["memory"], cfg["observation"]
    st = replace(state, notes=[])
    before = st.cap

    def decide(kind, after, reason):
        st.cap = float(after)
        if after < before:
            st.last_decrease = s.t
            st.healthy_since = None
        elif after > before:
            st.last_increase = s.t
        return st, {"kind": kind, "before": before, "after": st.cap, "reason": reason}

    if s.age_s > o["stale_core_sample_seconds"] or s.cpu_busy is None or s.available_gib is None:
        st.mode, st.admission_open, st.admission_reason = "UNKNOWN", False, "DEGRADED_TELEMETRY"
        st.healthy_since = None
        if st.cap > c["stale_cap_percent"]:
            return decide("stale_clamp", c["stale_cap_percent"], "core telemetry older than "
                          f"{o['stale_core_sample_seconds']} s: no new admissions, cap held at or below "
                          f"{c['stale_cap_percent']}%")
        return st, None

    ram_low = s.available_gib < m["physical_available_target_gib"]
    head, fall = s.commit_headroom_gib, s.commit_fall_gib_per_min
    commit_low = head is not None and head < m["commit_headroom_target_gib"]
    # headroom that falls fast enough to be gone within minutes counts as low already: on 10-23 it went from 53 to
    # 0 GiB in ten minutes and the plain target above caught it with 4 GiB left
    alarm_rate = m["commit_fall_alarm_gib_per_min"]
    commit_going = (alarm_rate is not None and head is not None and fall is not None and fall >= alarm_rate
                    and head / fall <= m["commit_fall_alarm_minutes_left"])
    # and once it fires it stays on until the fall has stayed under the hold rate for the quiet time (no rate counts
    # as quiet), or headroom is back at the release level: on 10-23 the fall slowed to 1.3 GiB/min with 37 GiB left
    # from 03:10:27 to 03:13:05, minutes before it filled commit, and an alarm that did not stay on let admission
    # open again for 199 s of the storm
    slow = m["commit_fall_hold_gib_per_min"] if m["commit_fall_hold_gib_per_min"] is not None else alarm_rate
    quiet, back = m["commit_fall_quiet_seconds"], m["commit_fall_release_headroom_gib"]
    if commit_going:
        st.fall_alarm_at, st.fall_quiet_since = s.t, None
    elif st.fall_alarm_at is not None:
        if fall is not None and slow is not None and fall >= slow:
            st.fall_quiet_since = None
        elif st.fall_quiet_since is None:
            st.fall_quiet_since = s.t
        if (st.fall_quiet_since is not None and s.t - st.fall_quiet_since >= quiet) or \
                (back is not None and head is not None and head >= back):
            st.fall_alarm_at = st.fall_quiet_since = None
    commit_held = not commit_going and st.fall_alarm_at is not None
    st.mode = {"ok": "OBSERVED_OK" if s.experience_kind == "media" else "PROXY_OK", "degraded": "DEGRADED",
               "severe": "DEGRADED"}.get(s.experience, "SYSTEM_ONLY")
    if ram_low or commit_low or commit_going or commit_held:
        ago = s.t - st.fall_alarm_at if commit_held else None
        what = ("Available RAM below target" if ram_low else "commit headroom below target" if commit_low else
                f"commit headroom falls {fall:.1f} GiB/min, full in {head / fall:.1f} min" if commit_going else
                f"commit headroom fell fast {ago:.0f} s ago and " + (
                    f"still falls {fall:.1f} GiB/min" if st.fall_quiet_since is None else
                    f"has fallen slower for {s.t - st.fall_quiet_since:.0f} of {quiet:g} s"))
        if commit_held:
            st.notes.append(f"commit_fall_alarm_held: it fell fast {ago:.0f} s ago, held until it falls under "
                            f"{slow:g} GiB/min for {quiet:g} s" if slow is not None else
                            f"commit_fall_alarm_held: it fell fast {ago:.0f} s ago, held for {quiet:g} s of quiet")
        st.admission_open, st.admission_reason = False, "CAPACITY_PRESSURE"
        st.healthy_since = None
        st.notes.append("CPU throttling does not return memory")
        if st.cap > c["memory_alarm_cap_percent"]:
            return decide("memory_alarm", c["memory_alarm_cap_percent"],
                          f"{what}: no new admissions, cap to {c['memory_alarm_cap_percent']}%")
        return st, None
    st.admission_open, st.admission_reason = True, ""

    ceiling = max_allowed(s, cfg)
    pool = s.pool_cores or 0.0
    cap_cores = st.cap / 100 * s.ncpu
    machine = s.machine_cpus or s.ncpu
    # idle CPUs open to the agents: the CPUs kept from them count as idle. The probe is pinned to the agents' CPUs
    # only while some are kept from them (daemon.start_probe); with every CPU open it runs anywhere
    idle = max(0.0, machine * (1 - s.cpu_busy) - (machine - s.ncpu))
    if s.experience in ("degraded", "severe"):
        if pool < c["agent_cpu_low_cores"]:
            st.healthy_since = None
            st.notes.append("intervention_no_observed_benefit: foreground degraded but agents use little CPU")
            return st, None
        share_line = c["backoff_min_agent_share"]
        busy_cores = machine * s.cpu_busy
        if (share_line is not None and s.pool_priority == "below_normal" and busy_cores > 0
                and pool < share_line * busy_cores):
            # the agents run below_normal, so a Normal thread such as the probe goes before them (E9); what keeps it
            # waiting is mostly the other busy CPUs, and a lower agent cap cannot hand those back. On 11-13 the cap
            # was cut to 10% 68 times with the agents at a tenth of the busy cores in the median (svchost, Defender,
            # Cursor), and on 11-14 03:17 from 74% to 18% in 24 s with WSL and claude.exe outside the pool. Blind
            # spot: work the agents cause outside their jobs, Defender scanning what they start, counts as someone
            # else's. Severe too, and the healthy clock stops, as for idle agents: the cap neither falls nor rises
            st.healthy_since = None
            st.notes.append(f"load_outside_agents: foreground {s.experience} with agents at {pool:.1f} of "
                            f"{busy_cores:.1f} busy cores, under {share_line:g} of them: cap held")
            return st, None
        if s.experience == "degraded" and c["backoff_idle_cores"] is not None and idle >= c["backoff_idle_cores"]:
            # with CPUs left idle over the window the foreground did not wait for a CPU, so a lower agent cap would
            # not have helped; the healthy clock keeps running. A severe window still backs off.
            st.notes.append(f"not_cpu_contention: foreground degraded with {idle:.1f} CPUs idle, cap held")
            return st, None
        st.healthy_since = None
        cooled = s.t - st.last_decrease >= c["decrease_cooldown_seconds"]
        if cooled and st.cap > c["minimum_cap_percent"]:
            after = max(c["minimum_cap_percent"], math.floor(st.cap * c["decrease_factor"]))
            return decide("foreground_backoff", after, f"foreground {s.experience} ({s.experience_kind}): "
                          f"cap x{c['decrease_factor']}")
        return st, None

    if st.cap > ceiling:
        return decide("ceiling_clamp", ceiling, f"no valid foreground sensor for a higher cap (mode {st.mode})")
    if st.healthy_since is None:
        st.healthy_since = s.t
    healthy_for = s.t - st.healthy_since
    wants_more = pool >= c["demand_fraction_for_increase"] * cap_cores
    free = min(idle, s.ncpu - pool)  # idle CPUs the agents could grow into
    fast = c["recover_idle_cores"] is not None and free >= c["recover_idle_cores"]
    wait = c["recover_idle_wait_seconds"] if fast else c["healthy_before_increase_seconds"]
    hold = m["commit_fall_hold_gib_per_min"]
    if hold is not None and fall is not None and fall >= hold:
        # more agent CPU while commit drains feeds the drain; the healthy clock keeps running
        st.notes.append(f"commit_falling: headroom falls {fall:.1f} GiB/min, cap held")
        return st, None
    if (healthy_for >= wait and wants_more and st.cap < ceiling
            and s.t - st.last_increase >= c["increase_spacing_seconds"]):
        step = c["increase_step_percentage_points"]
        if fast:
            step = max(step, math.floor(100 * c["recover_idle_share"] * free / s.ncpu))
        after = min(ceiling, st.cap + step)
        return decide("recover", after, f"healthy {healthy_for:.0f} s and agents use "
                      f"{pool:.1f} of {cap_cores:.1f} cores"
                      + (f", {free:.1f} CPUs idle" if fast else "") + f": +{step} points")
    return st, None


# ---- sessions inside the pool --------------------------------------------------------------------

def weighted_maxmin(budget, demand, weight):
    """Give every session min(demand, its weighted share); split what the satisfied ones leave by weight."""
    alloc, left, b = {}, dict(demand), budget
    while left:
        unit = b / sum(weight[k] for k in left)
        done = [k for k in left if left[k] <= weight[k] * unit]
        if not done:
            alloc.update({k: weight[k] * unit for k in left})
            break
        for k in done:
            alloc[k] = left.pop(k)
            b -= alloc[k]
    return alloc


@dataclass
class AllocState:
    caps: dict = field(default_factory=dict)       # session key -> cores, None = uncapped
    relaxed_ticks: int = 0


def allocate(state, budget_cores, sessions, cfg):
    """sessions: {key: {'allocation_weight', 'usage', 'paused'}}. Returns (new_state, changes {key: cores or None})."""
    c = cfg["cpu"]
    active = {k: v for k, v in sessions.items() if not v.get("paused")}
    used = sum(v["usage"] for v in active.values())
    # A session presses its cap when it uses at least 90% of a cap Guardian set. Only then is its demand unknown
    # (it might take more); everyone else is asked for what they use plus headroom, so a light session lends
    # what it does not use. While anyone presses, caps stay: releasing them would hand the lent share back and
    # flip between capped and uncapped every few ticks.
    pressing = {k for k, v in active.items() if state.caps.get(k) is not None
                and v["usage"] >= 0.9 * state.caps[k] and v["usage"] >= c["min_session_cores"]}
    contended = len(active) > 1 and (used >= c["contention_fraction"] * budget_cores or bool(pressing))
    new = AllocState(dict(state.caps), state.relaxed_ticks)
    if not contended:
        new.relaxed_ticks += 1
        if new.relaxed_ticks >= c["relax_after_ticks"]:
            new.caps = {k: None for k in active}
        return new, _diff(state.caps, new.caps, active)
    new.relaxed_ticks = 0
    demand = {k: math.inf if k in pressing else v["usage"] * 1.2 + 0.2 for k, v in active.items()}
    alloc = weighted_maxmin(budget_cores, demand, {k: v["allocation_weight"] for k, v in active.items()})
    new.caps = {k: max(c["min_session_cores"], round(a, 2)) for k, a in alloc.items()}
    return new, _diff(state.caps, new.caps, active)


def _diff(old, new, active):
    out = {}
    for k in active:
        a, b = old.get(k), new.get(k)
        if a is None and b is None:
            continue
        if a is None or b is None or abs(a - b) > max(0.05, 0.05 * a):
            out[k] = b
    return out


# ---- admission -----------------------------------------------------------------------------------

def admission(est_gib, s, unused_ram_gib, unused_commit_gib, cap_state, cfg, manual_hold=False, agents_gib=None):
    """Returns (ok, reason, numbers). Room = current headroom minus the target, the margin and growth that
    running work already reserved but has not used yet (what it already uses is in the live numbers). The commit
    target is at least the commit reserve: a run admitted into it would join a job whose limit leaves it no room to
    grow. With an agent memory budget, the budget minus what the agents hold and have reserved is a room as well."""
    m = cfg["memory"]
    if not (isinstance(est_gib, (int, float)) and not isinstance(est_gib, bool)
            and math.isfinite(est_gib) and est_gib >= 0):
        return False, "INVALID_ESTIMATE", {"est_gib": None, "ram_room_gib": None, "commit_room_gib": None}
    ram_room = (s.available_gib or 0) - m["physical_available_target_gib"] - m["physical_admission_margin_gib"] \
        - unused_ram_gib
    commit_room = (s.commit_headroom_gib if s.commit_headroom_gib is not None else math.inf) \
        - max(m["commit_headroom_target_gib"], m["commit_reserve_gib"] or 0) - m["commit_admission_margin_gib"] \
        - unused_commit_gib
    nums = {"est_gib": round(est_gib, 2), "ram_room_gib": round(ram_room, 2),
            "commit_room_gib": round(commit_room, 2) if commit_room != math.inf else None}
    if manual_hold:
        return False, "HELD_BY_USER", nums
    if not cap_state.admission_open:
        return False, cap_state.admission_reason or "ADMISSION_CLOSED", nums
    if est_gib > ram_room:
        return False, "CAPACITY_PRESSURE: RAM room {:.1f} GiB < estimate {:.1f} GiB".format(ram_room, est_gib), nums
    if est_gib > commit_room:
        return False, "CAPACITY_PRESSURE: commit room {:.1f} GiB < estimate {:.1f} GiB".format(commit_room, est_gib), nums
    budget = m["agent_memory_budget_gib"]
    if budget is not None and agents_gib is not None:
        nums["budget_room_gib"] = round(budget - agents_gib - unused_ram_gib, 2)
        if est_gib > nums["budget_room_gib"]:
            return False, "AGENT_MEMORY_BUDGET: room {:.1f} GiB of {:g} < estimate {:.1f} GiB".format(
                nums["budget_room_gib"], budget, est_gib), nums
    return True, "", nums


def launch_slot(now, active_starts, last_launch, cfg):
    """Burst control for work without a profile: at most N launches observed at once, spaced apart.
    active_starts = start times of unprofiled runs still inside their observation window."""
    u = cfg["unknown_work"]
    live = [t for t in active_starts if now - t < u["initial_observation_seconds"]]
    if len(live) >= u["maximum_simultaneous_launch_observations"]:
        return False, "launch observation slots full"
    if now - last_launch < u["launch_spacing_ms"] / 1000:
        return False, "launch spacing"
    return True, ""


def estimate(profile_rows, requested_gib, cfg):
    """Memory estimate for a new run: explicit request > profile of successful runs > exploration default.
    profile_rows = peak commit (GiB) of earlier successful, unconstrained runs with the same fingerprint."""
    if requested_gib is not None and not isinstance(requested_gib, bool):
        try:
            req = float(requested_gib)
        except (TypeError, ValueError):
            req = math.nan
        if math.isfinite(req) and req > 0:
            return req, "requested", 0
    rows = sorted(r for r in profile_rows if r is not None)
    n = len(rows)
    if n >= 3:
        return rows[min(n - 1, math.ceil(0.9 * n) - 1)], f"profile p90 of {n}", n
    if n:
        return rows[-1] * 1.2, f"max of {n} x1.2", n
    return cfg["memory"]["exploration_reservation_gib"], "exploration", 0


# ---- the srun queue ------------------------------------------------------------------------------

CLASS_RANK = {"exempt": -1, "focus": 0, "normal": 1, "batch": 2}
QUEUE_ORDERS = ("class_fifo", "fifo", "sjf", "hrrn", "fair")


def estimate_seconds(durations, cfg):
    """Expected wall seconds of a new run: the median of earlier successful runs of the same command."""
    rows = sorted(d for d in durations if d is not None and d >= 0)
    n = len(rows)
    if not n:
        return float(cfg["queue"]["default_run_seconds"]), "default"
    return (rows[n // 2] if n % 2 else (rows[n // 2 - 1] + rows[n // 2]) / 2), f"median of {n}"


def queue_order(runs, order, now):
    """Waiting runs in the order admission tries them. A run is a dict with cls, t_request, est_s (from
    estimate_seconds) and share (CPU seconds its session has used, over its class weight). Stan's exempt runs come
    first in every order. Admission still tries each run in turn, so a small run starts while a bigger one ahead
    of it waits for memory.
      class_fifo  class rank, then arrival (the order of 10-13)
      fifo        arrival only
      sjf         shortest expected run first; a long run waits for as long as short ones keep arriving
      hrrn        highest response ratio (wait + expected) / expected: short runs first, and waiting lifts a
                  long one until it goes
      fair        the session that used the least CPU per class weight first"""
    if order not in QUEUE_ORDERS:
        raise ValueError(f"queue order must be one of {', '.join(QUEUE_ORDERS)}")

    def key(r):
        late = r["cls"] != "exempt"
        if order == "fifo":
            return late, r["t_request"]
        if order == "sjf":
            return late, r["est_s"], r["t_request"]
        if order == "hrrn":
            est = max(r["est_s"], 1.0)
            return late, -(now - r["t_request"] + est) / est, r["t_request"]
        if order == "fair":
            return late, r["share"], r["t_request"]
        return late, CLASS_RANK.get(r["cls"], 1), r["t_request"]
    return sorted(runs, key=key)


# ---- memory pressure on running work ----
@dataclass
class MemState:
    since: float = None  # when the current pressure began
    rung: int = 0        # 0 nothing, 1 trim working sets while pressure_trim is on, 2 pause the largest session
    #                      (and trim while pressure_trim is on)


def memory_pressure(s, agents_gib, cfg, margin=0.0):
    """Why memory is over the line, or "" when it is not: available RAM below Stan's reserve, or the agents' private
    commit over their budget when one is set. margin moves both lines inward (release only well inside them)."""
    m = cfg["memory"]
    if s.available_gib is not None and s.available_gib < m["physical_available_target_gib"] + margin:
        return f"available RAM {s.available_gib:.1f} GiB, Stan keeps {m['physical_available_target_gib']:g}"
    budget = m["agent_memory_budget_gib"]
    if budget is not None and agents_gib is not None and agents_gib > budget - margin:
        return f"agents hold {agents_gib:.1f} GiB, budget {budget:g}"
    return ""


def memory_step(st, s, agents_gib, cfg):
    """The ladder for work that already runs, since a CPU cap returns no memory: trim the agents' working sets
    (their pages go to the standby and modified lists, which hands RAM back but not commit), then, if Stan turned
    it on and pressure lasts, pause the session holding the most. The rung follows pressure_trim and pressure_pause on
    every step, so a step turned off ends while pressure lasts. Returns (state, decision or None)."""
    m = cfg["memory"]
    why, held = memory_pressure(s, agents_gib, cfg), None
    if not why:
        if not st.rung and st.since is None:
            return MemState(), None
        # pressure is being timed, at rung 0 too (pressure_trim off, the pause not due yet): the same band holds, so
        # memory hovering at the line does not restart the clock and put the pause off
        why = memory_pressure(s, agents_gib, cfg, m["pressure_release_margin_gib"])
        if not why:
            if not st.rung:  # no step was taken, so there is nothing to relieve
                return MemState(), None
            return MemState(), {"kind": "memory_relief", "rung": 0,
                                "reason": f"{m['pressure_release_margin_gib']:g} GiB inside the line again"}
        # inside the line but not by the margin yet: hold the rung, so no step is added, but a step turned off ends
        why, held = f"{why}, not {m['pressure_release_margin_gib']:g} GiB inside the line yet", st.rung
    since = s.t if st.since is None else st.since
    rung = 1 if m["pressure_trim"] else 0
    if m["pressure_pause"] and s.t - since >= m["pressure_pause_after_seconds"] and held in (None, 2):
        rung = 2
    new = MemState(since, rung if held is None else min(rung, held))
    if new.rung == st.rung:
        return new, None
    what = {0: "no step taken", 1: "trim the agents' working sets",
            2: "pause the session holding the most memory"}[new.rung]
    if new.rung < st.rung:  # pressure lasts, and the time it lasted only grows: a step was turned off
        what = f"{'pressure_pause' if st.rung == 2 else 'pressure_trim'} turned off, {what}"
    return new, {"kind": "memory_pressure", "rung": new.rung, "reason": f"{why}: {what}"}


# ---- commit reserve (2026-10-24) ----
# A limit is written again when it should be this much tighter (at once) or looser (lazily), in GiB. Replayed on main's
# samples 10-19 to 10-23 with one job of steady commit: about 70 writes an hour, 150 in the 25 minutes of the storm.
RESERVE_TIGHTEN_GIB, RESERVE_LOOSEN_GIB = 0.25, 1.0
# a job is held (one decision row) once the spare is under the first, and let go (one row) once it is back at the second
RESERVE_CLAMP_GIB, RESERVE_UNCLAMP_GIB = 0.5, 2.0
# a session the floor gives this much room is let go too: with a floor of 2 GiB it never gets 2 GiB from it
FLOOR_UNCLAMP_GIB = 1.0
# the band (reserve_engaged) lets the limits go once the spare is back at commit_reserve_engage_gib plus this
RESERVE_LIFT_GIB = 4.0
# a desktop job's memory limit is read back rounded to 0.01 GiB, so a lift this close to its static limit is done
RESERVE_SAME_GIB = 0.01


def reserve_engaged(was, head_gib, cfg):
    """Whether the commit reserve holds the jobs' limits this tick; was: whether it held them at the last one. It
    engages once the spare, the headroom above the reserve, is under memory.commit_reserve_engage_gib, and lets go
    once the spare is back at that line plus RESERVE_LIFT_GIB, so a spare hovering at the line does not set and lift
    the limits by turns. While it is not engaged no job carries a limit of the reserve's, so a daemon that is
    hard-killed then leaves none behind. A headroom that could not be read keeps the answer as it was. The line None:
    always engaged, as guardian-policy/4 was. The reserve off: never."""
    m = cfg["memory"]
    reserve, line = m["commit_reserve_gib"], m["commit_reserve_engage_gib"]
    if reserve is None:
        return False
    if line is None:
        return True
    if head_gib is None:
        return bool(was)
    spare = head_gib - reserve
    return spare < line or (bool(was) and spare < line + RESERVE_LIFT_GIB)


def _same_limit(a, b):
    return a is None and b is None or (a is not None and b is not None and abs(a - b) < RESERVE_SAME_GIB)


def floor_room(head_gib, commit_gib, cfg):
    """How much a session's job may still grow whatever the spare is: up to memory.session_commit_floor_gib in all, and
    never into the last memory.commit_headroom_target_gib of the machine's headroom. The floor is a size, not an
    allowance on top of the commit, so a job that keeps growing uses it up once and does not get it again each tick."""
    m = cfg["memory"]
    if m["session_commit_floor_gib"] is None:
        return 0.0
    return max(0.0, min(m["session_commit_floor_gib"] - commit_gib, head_gib - m["commit_headroom_target_gib"]))


def reserve_limit(head_gib, commit_gib, reserve_gib, static_gib=None, floor_gib=0.0):
    """The job memory limit, in GiB, of a job holding commit_gib while the system has head_gib of commit headroom: its
    commit plus the headroom above the reserve, at most static_gib when a static limit is set, and never under its
    commit. floor_gib: the room floor_room gives it, used when it is more than the spare. With the reserve off (None),
    the static limit alone. None: no limit."""
    if reserve_gib is None:
        return static_gib
    want = commit_gib + max(floor_gib, head_gib - reserve_gib, 0.0)
    return want if static_gib is None else max(commit_gib, min(want, static_gib))


def reserve_due(written_gib, want_gib):
    """Whether a job whose limit is written_gib should get want_gib (None: no limit): at once when it is tighter by
    RESERVE_TIGHTEN_GIB, only when looser by RESERVE_LOOSEN_GIB, so a limit is not rewritten every tick."""
    if written_gib is None or want_gib is None:
        return written_gib != want_gib
    return want_gib < written_gib - RESERVE_TIGHTEN_GIB or want_gib >= written_gib + RESERVE_LOOSEN_GIB


def reserve_step(clamped, head_gib, jobs, cfg, engaged=True, sessions=frozenset()):
    """One tick of the commit reserve. Every job gets the whole spare (the headroom above the reserve) on top of its own
    commit: what one job takes leaves the next tick's spare smaller for all of them, and a single job growing fast
    is the case the reserve is for. jobs: {key: (commit GiB or None when it could not be read, static limit GiB or
    None, limit written GiB or None)}. Returns (spare GiB or None, frozenset of the keys held near their commit,
    {key: limit GiB to write, None for no limit}, [(key, True when now held or False when let go)]). A job is held
    once the spare is under RESERVE_CLAMP_GIB and let go once it is back at RESERVE_UNCLAMP_GIB, so a decision row
    marks each crossing, not each tick. A job whose commit could not be read keeps its limit and its state, and so
    does every job while the headroom could not be read; a job no longer in jobs drops out without a row.
    sessions: the keys that are one session's job. Each of those has floor_room as well when that is more than the
    spare, it is held by the larger of the two, one that sits at its limit is loosened at once,
    and at commit_headroom_target_gib its limit is tightened to the commit without the write step.
    engaged: reserve_engaged's answer for this tick. While the band is not engaged, or the reserve is off, each job
    goes back to its static limit, or none, in one write that needs no commit, and nothing is held."""
    reserve = cfg["memory"]["commit_reserve_gib"]
    if reserve is None or not engaged:
        writes = {k: static for k, (_, static, written) in jobs.items() if not _same_limit(written, static)}
        spare = None if reserve is None or head_gib is None else max(0.0, head_gib - reserve)
        return spare, frozenset(), writes, [(k, False) for k in jobs if k in clamped]
    if head_gib is None:
        return None, frozenset(k for k in clamped if k in jobs), {}, []
    spare = max(0.0, head_gib - reserve)
    held, writes, changes = set(), {}, []
    for key, (commit, static, written) in jobs.items():
        was = key in clamped
        if commit is None:
            if was:
                held.add(key)
            continue
        floor = floor_room(head_gib, commit, cfg) if key in sessions else 0.0
        now = max(spare, floor) < RESERVE_CLAMP_GIB or (
            was and spare < RESERVE_UNCLAMP_GIB and floor < FLOOR_UNCLAMP_GIB)
        if now:
            held.add(key)
        if now != was:
            changes.append((key, now))
        want = reserve_limit(head_gib, commit, reserve, static, floor)
        exact = starved = False
        if key in sessions and cfg["memory"]["session_commit_floor_gib"] is not None and written is not None:
            # the write step's slack, 0.25 GiB for each session, would come out of the last of the headroom here
            exact = head_gib <= cfg["memory"]["commit_headroom_target_gib"] and want < written - RESERVE_SAME_GIB
            starved = written - commit < RESERVE_CLAMP_GIB and want >= written + RESERVE_TIGHTEN_GIB
        if exact or starved or reserve_due(written, want):
            writes[key] = want
    return spare, frozenset(held), writes, changes


# ---- disk stalls (2026-11-17) ----
# Measured on the night of 11-14 (overnight monitor, 1,152 windows of 5 s, disk 0): busy % alone is no stall, 33 of the
# 58 windows at 95% or more read in under 5 ms (the 04:02 transcript scan, 4,000 to 7,700 reads/s at 1 to 2 ms). A read
# of 50 ms or more on average lay between p99 (35.6) and p99.5 (71.7) and picked out the slow episodes and nothing
# else: the agent scan at 03:27 (claude.exe of session 51492, queue 77 to 139), the 03:29 to 03:30 stall with no clear
# source, and two Codex flushes at 04:16 and 04:46 (562 ms), whose bytes reached the disk after codex.exe had stopped
# writing and were charged to no process. So the trigger is the disk's own counters, and the agents' share of the I/O
# bytes over a look-back long enough to cover that lag can only hold it back.
LEVEL_RANK = {None: 0, "ok": 1, "warn": 2, "severe": 3}


def long_disk_read(window):
    """A completed read averaged at least one second, including sparse samples below the enforcement threshold."""
    return bool(window and (window.get("reads_s") or 0) > 0 and (window.get("read_ms") or 0) >= 1000)


def disk_window_level(w, d):
    """One window of one disk: {"busy" %, "read_ms", "write_ms" (averages), "queue" (current), "reads_s", "seconds"
    (the window's length, 1 by default)} against cfg["disk"]. None while it saw fewer than min_reads_per_second reads:
    the latency of a read or two is no evidence either way. severe needs a read slower than severe_latency_ms on
    average over at least severe_min_reads reads, so one slow read in a quiet second is warn at most."""
    if not w or w.get("reads_s") is None or w.get("read_ms") is None:
        return None
    if w["reads_s"] < d["min_reads_per_second"]:
        return None
    reads = w["reads_s"] * w.get("seconds", 1)
    if w["read_ms"] >= d["severe_latency_ms"] and reads >= d["severe_min_reads"]:
        return "severe"
    if (w["read_ms"] >= d["warn_latency_ms"] or (w.get("write_ms") or 0) >= d["warn_latency_ms"]
            or ((w.get("busy") or 0) >= d["busy_percent"] and (w.get("queue") or 0) >= d["busy_queue"])):
        return "warn"
    return "ok"


def worst_disk(disks, d):
    """(name, window, level) of the disk worst off among {name: window}: the highest level, then the slowest reads,
    then the busiest; (None, None, None) without a disk. PhysicalDisk(_Total) would not do: on 11-17 a second, idle disk
    halved its busy % from about 02:15."""
    best = None
    for name, w in sorted((disks or {}).items()):
        lv = disk_window_level(w, d)
        key = (long_disk_read(w), LEVEL_RANK[lv], w.get("read_ms") or 0, w.get("busy") or 0)
        if best is None or key > best[0]:
            best = (key, name, w, lv)
    return (best[1], best[2], best[3]) if best else (None, None, None)


def disk_calm(w, d):
    """Whether a window counts toward relief: reads faster than relief_latency_ms, or too few reads to say, and no
    write at the warn line. A quiet disk is calm."""
    if not w:
        return True
    if (w.get("write_ms") or 0) >= d["warn_latency_ms"]:
        return False
    if w.get("reads_s") is None or w["reads_s"] < d["min_reads_per_second"] or w.get("read_ms") is None:
        return True
    return w["read_ms"] < d["relief_latency_ms"]


def disk_experience(levels, now, d):
    """sustained() over the levels of the last level_seconds: [(t, level)] oldest first. sustained() alone looks at
    the last three windows that had a level, so a stall followed by a quiet disk (no level) would stay degraded for as
    long as the disk stayed quiet; here a window older than level_seconds counts for nothing."""
    return sustained([lv for t, lv in levels if now - t < d["level_seconds"]])


def io_share(agent_rows, outside_rows, now, window_s):
    """The agents' share of all I/O bytes over the last window_s: agent_rows [(t, bytes)] from the jobs' I/O accounting,
    outside_rows [(t, bytes)] of the processes outside the jobs, each a delta since the row before. Returns (share or
    None, agent bytes, outside bytes or None); None without an outside row in the window, or without a byte. Both count
    logical bytes, cache hits, pipes and the network included, so the share is only good to hold an action back."""
    a = sum(b for t, b in agent_rows if 0 <= now - t < window_s)
    outs = [b for t, b in outside_rows if 0 <= now - t < window_s]
    if not outs:
        return None, a, None
    o = sum(outs)
    return (a / (a + o) if a + o > 0 else None), a, o


def top_outside(rows, now, window_s, n=3):
    """The n image names outside the jobs with the most I/O bytes over the last window_s, from [(t, {name: bytes})]:
    [(name, bytes)] most first."""
    got = {}
    for t, by in rows:
        if 0 <= now - t < window_s:
            for k, b in by.items():
                got[k] = got.get(k, 0) + b
    return sorted(((k, b) for k, b in got.items() if b > 0), key=lambda kv: (-kv[1], kv[0]))[:n]


def io_detail(rows, now, window_s, n=5):
    """For the ledger only, no rule reads it: the n images outside the jobs with the most read+write bytes over the
    last window_s, from [(t, {name: [read, write, processes]})], as [(name, read, write, processes)] most first. The
    bytes add up over the rows; processes is the most one row counted, since the same processes appear in each."""
    got = {}
    for t, by in rows:
        if 0 <= now - t < window_s:
            for k, (r, w, procs) in by.items():
                x = got.setdefault(k, [0, 0, 0])
                x[0], x[1], x[2] = x[0] + r, x[1] + w, max(x[2], procs)
    return sorted(((k, r, w, p) for k, (r, w, p) in got.items() if r + w > 0),
                  key=lambda x: (-(x[1] + x[2]), x[0]))[:n]


def disk_steps(cfg):
    """The disk ladder's steps that are on, in order: very_low I/O priority, the job I/O rate cap, the pause."""
    d = cfg["disk"]
    return [s for s, on in (("priority", d["throttle"]), ("rate_cap", d["rate_cap_iops"] is not None),
                            ("pause", d["pause"])) if on]


@dataclass
class DiskState:
    rung: int = 0              # steps of disk_steps taken, 0 none
    target: str = None         # the session they act on
    since: float = None        # when the steps began, for pause_after_seconds
    last_step: float = -math.inf
    calm_since: float = None   # since when every window counted toward relief
    notes: list = field(default_factory=list)


def _bytes(b):
    return f"{b / 2**30:.1f} GiB" if b >= 2**29 else f"{b / 2**20:.0f} MiB"


def disk_step(st, t, level, calm, share, sessions_bytes, outside, cfg, *, attribution=None):
    """One tick of the disk ladder. level: disk_experience; calm: disk_calm of every disk this tick; share: the part of
    all I/O bytes done by the sessions a step may act on (io_share, with exempt and paused sessions counted against);
    sessions_bytes: {session key: I/O bytes over share_seconds} of every session a step may act on (not exempt, not
    paused by Stan); outside: top_outside. The logical share can veto an action. A new restriction requires a
    current storage_attribution.Sampler confirmation for one eligible job on the affected disk. Under continued
    pressure, invalidated attribution releases the old target. Calm windows use the ordinary relief ladder."""
    d = cfg["disk"]
    st = replace(st, notes=[])
    steps = disk_steps(cfg)
    if st.target is not None and st.target not in sessions_bytes:
        if not st.rung:  # picked, but no step taken yet (the pause waits): pick again
            st.target = st.since = None
        else:
            return DiskState(), {"kind": "disk_relief", "rung": 0, "step": "all", "target": st.target,
                                 "reason": "the session left, or was exempted or paused: every step lifted"}
    if st.rung > len(steps):  # a step was turned off while it was taken
        st.rung = len(steps)
    if level in ("degraded", "severe"):
        st.calm_since = None
        line = d["backoff_min_agent_share"]
        target = attribution["target"] if attribution else None
        if line is not None and (share is None or share < line):
            who = ", ".join(f"{k} {_bytes(b)}" for k, b in outside) or "no process outside the jobs read"
            st.notes.append(f"disk_load_outside_agents: disk {level} with the agents at " + (
                f"{share:.2f} of the I/O bytes" if share is not None else "an unknown share of the I/O") +
                f" over {d['share_seconds']:g} s, under {line:g}: nothing done; most outside: {who}")
            target = None
        elif target not in sessions_bytes:
            target = None
            if any(sessions_bytes.values()):
                st.notes.append(f"disk_source_unconfirmed: disk {level}, no eligible job confirmed on the stalled disk")
            else:
                st.notes.append(f"disk_no_agent_session: disk {level}, and no eligible session recorded I/O")
        if st.target != target:
            if st.rung:
                if calm:
                    return st, None  # a prior slow window still contributes to the sustained level
                return DiskState(notes=st.notes), {"kind": "disk_relief", "rung": 0, "step": "all", "target": st.target,
                                                  "reason": "the previous target no longer has confirmed storage load"}
            st.target, st.since = target, t if target is not None else None
        if target is None or st.rung >= len(steps):
            return st, None
        if st.rung and t - st.last_step < d["step_seconds"]:
            return st, None
        nxt = steps[st.rung]
        if nxt == "pause" and t - st.since < d["pause_after_seconds"]:
            return st, None
        st.rung, st.last_step = st.rung + 1, t
        what = ("very_low I/O priority for its processes" if nxt == "priority" else "the session paused"
                if nxt == "pause" else f"its job's I/O capped at {d['rate_cap_iops']:g} IOPS")
        return st, {"kind": "disk_throttle", "rung": st.rung, "step": nxt, "target": st.target,
                    "reason": f"disk {level}, {st.target} accounted for {attribution['share_ops']:.0%} of storage "
                    f"operations and {attribution['share_bytes']:.0%} of bytes on {attribution['disk']} "
                    f"in the latest of {attribution['windows']} confirmed windows: {what}"}
    if not st.rung:
        return DiskState(), None
    if not calm:
        st.calm_since = None
        return st, None
    if st.calm_since is None:
        st.calm_since = t
    if t - st.calm_since < d["relief_seconds"]:
        return st, None
    step, target = steps[st.rung - 1], st.target
    st.rung, st.calm_since, st.last_step = st.rung - 1, t, t
    if not st.rung:
        st = DiskState()
    return st, {"kind": "disk_relief", "rung": st.rung, "step": step, "target": target,
                "reason": f"reads under {d['relief_latency_ms']:g} ms for {d['relief_seconds']:g} s: {step} lifted"}
