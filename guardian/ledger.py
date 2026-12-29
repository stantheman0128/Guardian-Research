"""guardian.sqlite3: runs, decisions, samples and reservations.

Kept apart from the collector's sentinel.db so the 1 Hz Guardian loop never waits on the collector's writes.
A run row is written before its process starts; a run found 'starting' or 'running' when the daemon starts
again is marked NEEDS_RECONCILIATION instead of being guessed.

Samples: the daemon writes one row a second to `samples`, which keeps the last 24 hours. Older rows move to
`archive`, one zlib-packed row per wall-clock minute, kept 90 days (archive_days); history() reads both. The
archive drops and rounds a few things, see compact(); docs/guardian.md (The ledger) has the format and the sizes.
"""
import collections
import heapq
import json
import math
import sqlite3
import threading
import time
import zlib
from pathlib import Path

SCHEMA_VERSION = 2
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, provider TEXT, session TEXT, cls TEXT, fingerprint TEXT, cwd TEXT, label TEXT,
  state TEXT, reason TEXT, est_gib REAL, est_source TEXT, unprofiled INTEGER,
  t_request REAL, t_start REAL, t_end REAL, pid INTEGER, exit_code INTEGER,
  cpu_s REAL, peak_commit_bytes INTEGER, constrained INTEGER DEFAULT 0, coverage TEXT);
CREATE INDEX IF NOT EXISTS runs_fp ON runs(fingerprint, state);
CREATE INDEX IF NOT EXISTS runs_t_request ON runs(t_request DESC);
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY, t REAL, kind TEXT, target TEXT, before TEXT, requested TEXT, readback TEXT,
  error TEXT, reason TEXT, policy_version TEXT);
CREATE INDEX IF NOT EXISTS decisions_t ON decisions(t);
CREATE TABLE IF NOT EXISTS samples (
  t REAL PRIMARY KEY, mode TEXT, cap REAL, cpu_busy REAL, pool_cores REAL, available_gib REAL,
  commit_headroom_gib REAL, experience TEXT, probe TEXT, sessions TEXT, apps TEXT, extra TEXT);
CREATE TABLE IF NOT EXISTS archive (t0 REAL PRIMARY KEY, n INTEGER, b BLOB);
"""
# a row's own columns; any other key of a row (foreground, outside, gpu) goes into the JSON column `extra`
COLUMNS = ("t", "mode", "cap", "cpu_busy", "pool_cores", "available_gib", "commit_headroom_gib", "experience",
           "probe", "sessions", "apps")
JSON_COLUMNS = ("probe", "sessions", "apps")
CHUNK_FORMAT = 1
APP_META = ("coverage", "hosts_guardian")  # stored once per chunk, not on every row
APP_META_REF = "~m"                        # an app entry's index into its chunk's meta list
ARCHIVE_BATCH_MINUTES = 10                 # moved per prune; a backlog continues on the next sample


def _round(v, n):
    t = type(v)  # JSON values only, so no subclasses; type() is the cheaper test on every value of every row
    if t is float:
        return round(v, n)
    if t is list:
        return [_round(x, n) for x in v]
    if t is dict:
        return {k: _round(x, n) for k, x in v.items()}
    return v


def _idle(v):
    """A session entry [usage, cap] with no use and no cap, 90% of all entries on 2026-10-20."""
    return isinstance(v, list) and len(v) == 2 and v[0] == 0 and v[1] is None


def compact(row):
    """A live row in archive form, and the session keys it names. The archive keeps everything except:
    t is cut to 0.1 s (down, so a row stays in its minute), floats in session entries are rounded to 3 decimals
    and every other float to 2, the probe's own t is dropped, and an idle session entry [0, null] is left out,
    since the chunk keeps every session key of its minute. Reading back gives each of those keys [0.0, null] in
    every row of that minute that has no other entry for it."""
    sessions = row.get("sessions")
    keys = list(sessions) if isinstance(sessions, dict) else []
    if isinstance(sessions, dict):
        sessions = {k: _round(v, 3) for k, v in sessions.items() if not _idle(v)}
    probe = row.get("probe")
    if isinstance(probe, dict):
        probe = {k: v for k, v in probe.items() if k != "t"}
    extra = {k: v for k, v in row.items() if k not in COLUMNS}
    return [math.floor(row["t"] * 10) / 10, row.get("mode"), _round(row.get("cap"), 2),
            _round(row.get("cpu_busy"), 2), _round(row.get("pool_cores"), 2), _round(row.get("available_gib"), 2),
            _round(row.get("commit_headroom_gib"), 2), row.get("experience"), _round(probe, 2), sessions,
            _round(row.get("apps"), 2), _round(extra, 2) or None], keys


def expand(c, keys):
    """An archived row (compact form) back in the shape of a live row."""
    row = dict(zip(COLUMNS, c))
    if isinstance(row["sessions"], dict):
        s = {k: [0.0, None] for k in keys}
        s.update(row["sessions"])
        row["sessions"] = s
    if c[11]:
        row.update(c[11])
    return row


def pack(keys, rows):
    """One minute's chunk: compact rows and the minute's session keys as JSON, zlib level 9. Each distinct
    coverage text and hosts_guardian value of the app entries is stored once, in `meta`."""
    meta, index, out = [], {}, []
    for c in rows:
        if isinstance(c[10], list):
            apps = []
            for a in c[10]:
                if isinstance(a, dict) and any(k in a for k in APP_META):
                    m = {k: a[k] for k in APP_META if k in a}
                    i = index.setdefault(json.dumps(m, sort_keys=True), len(meta))
                    if i == len(meta):
                        meta.append(m)
                    a = {k: v for k, v in a.items() if k not in APP_META}
                    a[APP_META_REF] = i
                apps.append(a)
            c = c[:10] + [apps] + c[11:]
        out.append(c)
    doc = {"v": CHUNK_FORMAT, "keys": sorted(keys), "meta": meta, "rows": out}
    return zlib.compress(json.dumps(doc, separators=(",", ":")).encode(), 9)


def unpack(blob):
    """(session keys, compact rows) of a chunk, app entries whole again."""
    doc = json.loads(zlib.decompress(blob))
    if doc.get("v") != CHUNK_FORMAT:
        raise ValueError(f"archive chunk format {doc.get('v')!r} is not one this version reads")
    meta = doc["meta"]
    for c in doc["rows"]:
        if isinstance(c[10], list):
            c[10] = [dict({k: v for k, v in a.items() if k != APP_META_REF}, **meta[a[APP_META_REF]])
                     if isinstance(a, dict) and APP_META_REF in a else a for a in c[10]]
    return doc["keys"], doc["rows"]


def merge_minute(rows, old=None):
    """(n, blob) of a minute's chunk: the live rows compacted and merged by t into the chunk already stored for that
    minute (old blob or None), oldest first. A live row whose archive form equals a stored row, same tenth of a
    second and same content, is that row archived before and is not added again, so archiving the same rows twice
    changes nothing. Each stored row stands for one live row: live rows are never merged with each other, so two
    equal rows within a tenth of a second both stay."""
    keys, merged, stored = set(), [], collections.Counter()
    if old is not None:
        old_keys, merged = unpack(old)
        keys.update(old_keys)
        stored.update(_same(c) for c in merged)
    for r in rows:
        c, k = compact(r)
        keys.update(k)
        if stored:
            s = _same(c)
            if stored[s]:
                stored[s] -= 1
                continue
        merged.append(c)
    merged.sort(key=lambda c: c[0])
    return len(merged), pack(keys, merged)


def _same(c):
    return json.dumps(c, sort_keys=True, separators=(",", ":"))


def live_row(r):
    """A `samples` row (COLUMNS then extra) as the dict the daemon wrote."""
    row = dict(zip(COLUMNS, r))
    for k in JSON_COLUMNS:
        row[k] = json.loads(row[k] or "null")
    if r[len(COLUMNS)]:
        row.update(json.loads(r[len(COLUMNS)]))
    return row


_FIELDS = COLUMNS[1:] + ("extra",)
_SAMPLE_SQL = ("INSERT INTO samples(t," + ",".join(_FIELDS) + ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
               "ON CONFLICT(t) DO UPDATE SET " + ",".join(f"{k}=excluded.{k}" for k in _FIELDS)
               + " WHERE " + " OR ".join(f"{k} IS NOT excluded.{k}" for k in _FIELDS))


class Ledger:
    def __init__(self, path, retention_s=24 * 3600, archive_days=90):
        if not archive_days > 0:
            raise ValueError("archive_days must be more than 0")
        self.path, self.retention_s, self.archive_days = str(path), retention_s, archive_days
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=5)
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
            self._migrate()
        self._last_prune = 0.0
        self._backlog = False

    def _migrate(self):
        """Schema 1 to 2 in place, in one transaction: the `extra` column (ADD COLUMN rewrites only the schema, not
        the rows) and the archive table, which SCHEMA has created already. It looks at the columns, not at the
        version number, so it also repairs a file whose number was written back."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if "extra" not in {r[1] for r in self.db.execute("PRAGMA table_info(samples)")}:
                self.db.execute("ALTER TABLE samples ADD COLUMN extra TEXT")
            self.db.execute("CREATE TABLE IF NOT EXISTS archive (t0 REAL PRIMARY KEY, n INTEGER, b BLOB)")
            self.db.execute("CREATE INDEX IF NOT EXISTS runs_t_request ON runs(t_request DESC)")
            self.db.execute("CREATE INDEX IF NOT EXISTS decisions_t ON decisions(t)")
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def close(self):
        with self.lock:
            self.db.close()

    def _x(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def reconcile_on_start(self):
        rows = self._x("SELECT run_id FROM runs WHERE state IN ('starting', 'running', 'queued')")
        self._x("UPDATE runs SET state='NEEDS_RECONCILIATION', reason='daemon restarted while the run was open' "
                "WHERE state IN ('starting', 'running', 'queued')")
        return [r[0] for r in rows]

    def last_lifecycle(self):
        """(t, kind) of the newest startup or shutdown row, or None. A startup row last means the daemon was killed."""
        rows = self._x("SELECT t, kind FROM decisions WHERE kind IN ('startup', 'shutdown') ORDER BY t DESC LIMIT 1")
        return tuple(rows[0]) if rows else None

    def run_requested(self, r):
        self._x("INSERT INTO runs (run_id, provider, session, cls, fingerprint, cwd, label, state, reason, est_gib, "
                "est_source, unprofiled, t_request, coverage) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r["run_id"], r["provider"], r["session"], r["cls"], r["fingerprint"], r.get("cwd"), r.get("label"),
                 "queued", r.get("reason", ""), r["est_gib"], r["est_source"], int(r["unprofiled"]), r["t_request"],
                 r.get("coverage", "enforced")))

    def run_update(self, run_id, **kw):
        if kw:
            cols = ", ".join(f"{k}=?" for k in kw)
            self._x(f"UPDATE runs SET {cols} WHERE run_id=?", (*kw.values(), run_id))

    def profile(self, fingerprint, limit=20):
        """Peak commit (GiB) of earlier successful runs that no memory limit could have cut short."""
        rows = self._x("SELECT peak_commit_bytes FROM runs WHERE fingerprint=? AND state='done' AND exit_code=0 "
                       "AND constrained=0 AND peak_commit_bytes IS NOT NULL ORDER BY t_end DESC LIMIT ?",
                       (fingerprint, limit))
        return [r[0] / 2**30 for r in rows]

    def durations(self, fingerprint, limit=20):
        """Wall seconds of earlier successful runs with the same fingerprint, newest first."""
        rows = self._x("SELECT t_end - t_start FROM runs WHERE fingerprint=? AND state='done' AND exit_code=0 "
                       "AND t_start IS NOT NULL AND t_end IS NOT NULL ORDER BY t_end DESC LIMIT ?",
                       (fingerprint, limit))
        return [r[0] for r in rows]

    def decision(self, kind, target, before=None, requested=None, readback=None, error=None, reason="",
                 policy_version=""):
        enc = lambda v: None if v is None else json.dumps(v, default=str)
        self._x("INSERT INTO decisions (t, kind, target, before, requested, readback, error, reason, policy_version) "
                "VALUES (?,?,?,?,?,?,?,?,?)", (time.time(), kind, target, enc(before), enc(requested), enc(readback),
                                               error, reason, policy_version))

    def sample(self, row):
        extra = {k: v for k, v in row.items() if k not in COLUMNS}
        # Retain each timestamp and every field. Only an identical replay
        # at the same timestamp can skip updating the existing row.
        def encode(value):
            return json.dumps(value, separators=(",", ":"))
        self._x(_SAMPLE_SQL, (row["t"], row["mode"], row["cap"], *(row.get(k) for k in _FIELDS[2:7]),
                              encode(row.get("probe")), encode(row.get("sessions")), encode(row.get("apps")),
                              json.dumps(extra, separators=(",", ":"), default=str) if extra else None))
        now = time.time()
        if self._backlog or now - self._last_prune > 600:
            self._last_prune, self._backlog = now, False  # a prune that raises is tried again in 600 s, not each tick
            self._backlog = self.prune(now)

    def prune(self, now=None):
        """Move the live rows older than retention_s to the archive, then drop archive chunks older than archive_days
        and decisions older than 30 days. True while older rows wait for the next call (see archive_before)."""
        now = time.time() if now is None else now
        more = self.archive_before(now - self.retention_s)
        self._x("DELETE FROM archive WHERE t0 <= ?", (now - self.archive_days * 86400 - 60,))
        self._x("DELETE FROM decisions WHERE t < ?", (now - 30 * 86400,))
        self._x("DELETE FROM runs WHERE state NOT IN ('starting', 'running', 'queued') "
                "AND COALESCE(t_end, t_request) < ?", (now - self.archive_days * 86400,))
        return more

    def archive_before(self, cutoff, max_minutes=ARCHIVE_BATCH_MINUTES):
        """Archive and delete the live rows of the wall-clock minutes that ended by cutoff, the oldest max_minutes of
        them, in one transaction: a crash leaves either the rows in `samples` or their chunks in `archive`, never
        both or neither. A minute that already has a chunk is merged into it (merge_minute). Returns True when
        more such rows are left."""
        edge = math.floor(cutoff / 60) * 60  # rows before it fill complete minutes only
        with self.lock:
            db = self.db
            db.execute("BEGIN IMMEDIATE")
            try:
                first = db.execute("SELECT MIN(t) FROM samples").fetchone()[0]
                end = edge if first is None else min(edge, (math.floor(first / 60) + max_minutes) * 60)
                minutes = {}
                if first is not None and first < edge:
                    for r in db.execute(f"SELECT {', '.join(COLUMNS)}, extra FROM samples WHERE t < ? ORDER BY t",
                                        (end,)):
                        minutes.setdefault(math.floor(r[0] / 60) * 60, []).append(live_row(r))
                for t0, rows in minutes.items():
                    old = db.execute("SELECT b FROM archive WHERE t0 = ?", (t0,)).fetchone()
                    n, blob = merge_minute(rows, old[0] if old else None)
                    db.execute("INSERT OR REPLACE INTO archive (t0, n, b) VALUES (?,?,?)", (t0, n, blob))
                if minutes:
                    db.execute("DELETE FROM samples WHERE t < ?", (end,))
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
        return bool(minutes) and end < edge

    def history(self, t0, t1=None):
        """Every sample from t0 up to t1 (default: all), oldest first, from the archive and the live table, each a
        dict shaped like the row the daemon wrote (archived rows as compact() says). A generator over a connection
        of its own, in one read transaction: rows moving to the archive meanwhile are seen once, and the daemon's
        connection is never held up."""
        db = sqlite3.connect(Path(self.path).resolve().as_uri() + "?mode=ro", uri=True, isolation_level=None,
                             timeout=5)
        try:
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("BEGIN")
            hi = math.inf if t1 is None else t1
            yield from heapq.merge(self._archived(db, t0, hi), self._live(db, t0, hi), key=lambda r: r["t"])
        finally:
            db.close()

    @staticmethod
    def _archived(db, t0, t1):
        cur = db.execute("SELECT b FROM archive WHERE t0 >= ? AND t0 < ? ORDER BY t0",
                         (math.floor(t0 / 60) * 60, min(t1, 1e300)))
        for (b,) in iter(cur.fetchone, None):
            keys, rows = unpack(b)
            for c in rows:
                if t0 <= c[0] < t1:
                    yield expand(c, keys)

    @staticmethod
    def _live(db, t0, t1):
        cur = db.execute(f"SELECT {', '.join(COLUMNS)}, extra FROM samples WHERE t >= ? AND t < ? ORDER BY t",
                         (t0, min(t1, 1e300)))
        for r in iter(cur.fetchone, None):
            yield live_row(r)

    def recent_decisions(self, n=40):
        rows = self._x("SELECT t, kind, target, before, requested, readback, error, reason FROM decisions "
                       "ORDER BY id DESC LIMIT ?", (n,))
        keys = ("t", "kind", "target", "before", "requested", "readback", "error", "reason")
        return [dict(zip(keys, r)) for r in rows]

    def recent_runs(self, n=30):
        rows = self._x("SELECT run_id, provider, session, cls, label, state, reason, est_gib, est_source, t_request, "
                       "t_start, t_end, exit_code, cpu_s, peak_commit_bytes FROM runs ORDER BY t_request DESC LIMIT ?",
                       (n,))
        keys = ("run_id", "provider", "session", "cls", "label", "state", "reason", "est_gib", "est_source",
                "t_request", "t_start", "t_end", "exit_code", "cpu_s", "peak_commit_bytes")
        return [dict(zip(keys, r)) for r in rows]

    def samples_since(self, t0):
        rows = self._x("SELECT t, mode, cap, cpu_busy, pool_cores, experience, probe, sessions FROM samples "
                       "WHERE t >= ? ORDER BY t", (t0,))
        return [{"t": r[0], "mode": r[1], "cap": r[2], "cpu_busy": r[3], "pool_cores": r[4], "experience": r[5],
                 "probe": json.loads(r[6] or "null"), "sessions": json.loads(r[7] or "null")} for r in rows]
