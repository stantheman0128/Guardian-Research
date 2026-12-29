"""Project disk stalls onto system health and save the observed interval independently of throttling."""
import json
import math
import sqlite3
from pathlib import Path

from guardian import policy


def stall_level(disk):
    """A completed read taking seconds matters to responsiveness even on a low-throughput disk."""
    raw, rolling = disk.get("level"), disk.get("experience")
    if "severe" in (raw, rolling) or policy.long_disk_read(disk):
        return "severe"
    return "degraded" if rolling == "degraded" else None


def display(row, episode):
    """For ledger rows and API state. The raw foreground inputs remain available to the foreground controller."""
    live_disk = row.get("disk") or {}
    immediate = None
    if "window" in live_disk:  # API snapshot: its disk fields have a different shape from ledger evidence
        immediate = stall_level({**(live_disk.get("window") or {}),
                                 "level": live_disk.get("level"), "experience": live_disk.get("experience")})
    if not episode and not immediate:
        return row
    result = dict(row, disk_episode=dict(episode) if episode else None)
    mode = row.get("foreground_mode", row.get("mode"))
    exp = row.get("foreground_experience", row.get("experience"))
    result.update(foreground_mode=mode, foreground_experience=exp, mode=mode, experience=exp)
    level = None
    if episode and episode["ended"] is None:
        stale = "window" in live_disk and row.get("t", 0) - episode["last_sample"] > 10
        level = "unknown" if stale or episode["phase"] == "unobserved" else episode["severity"]
    if immediate and (level != "severe" or immediate == "severe"):
        level = immediate
    if level is None:
        return result
    foreground = exp.get("level") if isinstance(exp, dict) else str(exp).split("/")[0]
    if level != "severe" and (mode == "SEVERE" or foreground == "severe"
                              or (level == "unknown" and foreground == "degraded")):
        return result
    # The separate control flag / rollback state and stale core telemetry still have meaning while a disk stalls.
    if mode not in ("ROLLED_BACK", "UNKNOWN"):
        result["mode"] = level.upper()
    if isinstance(exp, dict):
        result["experience"] = dict(exp, level=level, kind="disk")
    else:
        result["experience"] = level + "/disk"
    return result


class Tracker:
    """One chronological stream. 'recovered' requires consecutive measured calm across the full relief interval."""

    def __init__(self, disk_cfg, cadence=1):
        self.cfg = disk_cfg
        self.cadence = cadence
        self.last_t = None
        self.episode = None
        self.gaps = []

    def project(self, row):
        if "disk_episode" in row or "foreground_mode" in row:
            # A native daemon may already have projected this ledger row. Recompute chronological evidence
            # from its original dimensions, including when a replay begins in the middle of an earlier episode.
            row = dict(row)
            row.pop("disk_episode", None)
            row["mode"] = row.pop("foreground_mode", row.get("mode"))
            row["experience"] = row.pop("foreground_experience", row.get("experience"))
        t = row["t"]
        if self.last_t is not None and t <= self.last_t:
            raise ValueError("disk episode samples must be strictly chronological")
        previous = self.last_t
        self.last_t = t
        self.gaps = []
        if self.episode and self.episode["ended"] is not None:
            self.episode = None
        disk = row.get("disk") or {}
        # Old ledger rows already record the PDH window's classified level before rounding the raw counters.
        # Do not assume the interval between rows is the sampling duration used by PDH.
        raw = disk.get("level") if "level" in disk else policy.disk_window_level(disk, self.cfg)
        severity = stall_level({**disk, "level": raw})
        if self.episode is None:
            if not severity:
                return row
            self.episode = {"started": t, "ended": None, "severity": severity, "phase": "stalled",
                            "last_sample": t, "last_stall": t, "calm_since": None, "missing_since": None,
                            "peak_read_ms": None, "peak_read_at": None, "peak_disk": None,
                            "sample_count": 0, "gap_count": 0}
        e = self.episode
        gap = previous is not None and previous >= e["started"] and t - previous > 2.5 * self.cadence
        if gap:
            self.gaps.append((previous, t, "missing Guardian samples"))
            e["gap_count"] += 1
            e["calm_since"] = None
        measured = disk.get("read_ms") is not None and disk.get("reads_s") is not None
        if measured and e["missing_since"] is not None:
            self.gaps.append((e["missing_since"], t, "disk reading unavailable"))
            e["missing_since"] = None
        latency = disk.get("read_ms")
        if latency is not None and (e["peak_read_ms"] is None or latency > e["peak_read_ms"]):
            e.update(peak_read_ms=latency, peak_read_at=t, peak_disk=disk.get("disk"))
        e["last_sample"] = t
        e["sample_count"] += 1
        if severity and measured:
            e["phase"], e["severity"], e["last_stall"], e["calm_since"] = "stalled", severity, t, None
        elif not measured:
            e["phase"], e["calm_since"] = "unobserved", None
            if e["missing_since"] is None:
                e["missing_since"] = t
                e["gap_count"] += 1
        else:
            e["phase"] = "recovering"
            calm = disk.get("calm", policy.disk_calm(disk, self.cfg))
            if not calm:
                e["calm_since"] = None
            elif e["calm_since"] is None:
                e["calm_since"] = t
            elif t - e["calm_since"] >= self.cfg["relief_seconds"]:
                e["phase"], e["ended"] = "recovered", t
        return display(row, e)

    def project_live(self, row):
        """Wall-clock-safe live projection for the 1 Hz daemon loop (handles NTP backward steps)."""
        t = row.get("t")
        if self.last_t is not None and t is not None and t <= self.last_t:
            if self.last_t - t <= 2.0:
                adj = dict(row, t=math.nextafter(self.last_t, math.inf))
                out = self.project(adj)
                return dict(out, t=t)
            self.last_t = None
            if self.episode and self.episode.get("ended") is None:
                self.episode["calm_since"] = None
                self.episode["phase"] = "unobserved"
        return self.project(row)


def read_current(path, *, since=None):
    """Read current evidence without creating or writing a file. since can fence out an old daemon's last sample."""
    path = Path(path)
    if not path.is_file():
        return None
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
    try:
        row = db.execute("SELECT summary FROM episodes WHERE ended IS NULL ORDER BY started DESC LIMIT 1").fetchone()
        episode = json.loads(row[0]) if row else None
        return episode if episode and (since is None or episode["last_sample"] >= since) else None
    finally:
        db.close()


class Archive:
    """Independent SQLite evidence file. Source rows are never modified. Overlapping reads and restarts are safe."""

    def __init__(self, path, disk_cfg, cadence=1):
        self.tracker = Tracker(disk_cfg, cadence)
        self.db = sqlite3.connect(path, timeout=2, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS episodes(started REAL PRIMARY KEY, ended REAL, summary TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS samples(t REAL PRIMARY KEY, started REAL NOT NULL, json TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS samples_episode ON samples(started, t);
            CREATE TABLE IF NOT EXISTS gaps(started REAL, previous REAL, following REAL, reason TEXT,
                                            PRIMARY KEY(started, previous, following, reason));
            CREATE TABLE IF NOT EXISTS checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), t REAL NOT NULL);
        """)
        self._restore()

    def _restore(self):
        cursor = self.db.execute("SELECT t FROM checkpoint WHERE id=1").fetchone()
        self.tracker.last_t = cursor[0] if cursor else None
        self.tracker.episode = self.latest()

    def latest(self):
        row = self.db.execute("SELECT summary FROM episodes ORDER BY started DESC LIMIT 1").fetchone()
        return json.loads(row[0]) if row else None

    def cursor(self):
        return self.tracker.last_t

    def prune(self, now, days=90):
        """Remove only whole, closed episodes older than the main ledger's retention period."""
        cutoff = now - days * 86400
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for table in ("samples", "gaps"):
                self.db.execute(f"DELETE FROM {table} WHERE started IN "
                                "(SELECT started FROM episodes WHERE ended < ?)", (cutoff,))
            self.db.execute("DELETE FROM episodes WHERE ended < ?", (cutoff,))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def ingest(self, rows):
        """Commit original/projected episode evidence, gaps, boundaries and replay position in one transaction."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            durable = self.db.execute("SELECT t FROM checkpoint WHERE id=1").fetchone()
            if durable and (self.cursor() is None or durable[0] > self.cursor()):
                self._restore()
            result = None
            changed = {}
            for row in rows:
                if self.cursor() is not None and row["t"] <= self.cursor():
                    continue
                result = self.tracker.project(row)
                episode = result.get("disk_episode")
                if episode is None:
                    continue
                started = episode["started"]
                changed[started] = episode
                self.db.execute("INSERT INTO samples VALUES(?,?,?)",
                                (row["t"], started, json.dumps(result, separators=(",", ":"))))
                self.db.executemany("INSERT INTO gaps VALUES(?,?,?,?)", ((started, *g) for g in self.tracker.gaps))
            for started, episode in changed.items():
                self.db.execute("INSERT OR REPLACE INTO episodes VALUES(?,?,?)",
                                (started, episode["ended"], json.dumps(episode, separators=(",", ":"))))
            # A healthy stretch can be replayed cheaply from the source after restart. Avoid forcing an extra
            # disk flush every second in ordinary use. Every actual episode observation is committed immediately.
            if result is not None and (changed or not durable or self.cursor() - durable[0] >= 60):
                self.db.execute("INSERT OR REPLACE INTO checkpoint VALUES(1,?)", (self.cursor(),))
            self.db.execute("COMMIT")
            return result
        except BaseException:
            self.db.execute("ROLLBACK")
            self._restore()
            raise

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
