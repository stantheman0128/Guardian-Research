"""Bounded, local-only resource change ledger.

Input process counters come from the collector's existing snapshot. Files are
metadata-only rolling inventories, never a claim to an atomic disk snapshot or
proof of which process wrote a file. No commands or file contents are persisted.
"""
from __future__ import annotations

import ctypes
import json
import math
import os
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path

MIB = 1024 ** 2
ALLOCATION_VERSION = "windows-handle-allocation-v2" if os.name == "nt" else "stat-blocks-v1"
DISK_KINDS = ("disk_space", "file_changes")


def atomic_json(path: Path, payload):
    temporary = path.with_name(path.name + f".{os.getpid()}.tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=True, allow_nan=False), encoding="ascii")
    os.replace(temporary, path)


def process_changes(previous, current, *, threshold=128 * MIB):
    """Creation identity prevents a reused PID from becoming a spurious delta."""
    def index(rows):
        return {(int(p["pid"]), str(p["created"])): p for p in rows
                if p.get("created") and int(p["pid"]) > 0}
    before, after = index(previous), index(current)
    changes = []
    for key in before.keys() | after.keys():
        old, new = before.get(key), after.get(key)
        kind = "started" if old is None else "exited" if new is None else "changed"
        row = new or old
        ws = (new or {}).get("working_set", 0) - (old or {}).get("working_set", 0)
        private_old = (old or {}).get("private_bytes", 0)
        private_new = (new or {}).get("private_bytes", 0)
        private = None if private_old is None or private_new is None else private_new - private_old
        changes.append(dict(pid=key[0], created=key[1], name=row["name"],
                            agent_tree=row.get("agent_tree"), kind=kind,
                            working_set_delta=ws, private_delta=private,
                            working_set=(new or {}).get("working_set", 0),
                            private_bytes=private_new,
                            significant=max(abs(ws), abs(private or 0)) >= threshold))
    changes.sort(key=lambda r: max(abs(r["working_set_delta"]), abs(r["private_delta"] or 0)), reverse=True)
    return changes


def default_roots():
    home = Path.home()
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local"))
    roaming = Path(os.environ.get("APPDATA", home / "AppData/Roaming"))
    return [str(p) for p in [roaming / "Cursor/User/globalStorage", roaming / "Cursor/logs",
                            local / "Temp", home / "Downloads", home / ".claude/debug",
                            home / ".codex/log"]]


def normalize_roots(paths):
    """Reject nested/duplicate roots and remote volumes; never resolve links."""
    accepted, rejected = [], []
    for raw in sorted(set(str(p) for p in paths), key=len):
        path = os.path.abspath(os.path.expanduser(os.path.expandvars(raw)))
        key = os.path.normcase(path)
        if path.startswith(("\\\\", "//")) or (os.name == "nt" and ctypes.windll.kernel32.GetDriveTypeW(str(Path(path).anchor)) == 4):
            rejected.append(dict(path=path, reason="remote_root"))
            continue
        if any(key == p or key.startswith(p.rstrip(os.sep) + os.sep) for p in accepted):
            rejected.append(dict(path=path, reason="overlapping_root"))
            continue
        accepted.append(key)
    return accepted, rejected


def allocated_size(path, info):
    if os.name != "nt":
        return int(info.st_blocks * 512) if hasattr(info, "st_blocks") else None
    return windows_allocated_size(path, info)


def windows_allocated_size(path, info):
    """Read one non-reparse file through a shared metadata handle; never read data.

    FileStandardInfo is cluster allocation for ordinary files. CompressionInfo
    supplies physical storage for compressed/sparse files instead of EOF.
    A failed query or identity change is unknown, never a zero allocation.
    """
    from ctypes import wintypes

    class Standard(ctypes.Structure):
        _fields_ = [("allocation", ctypes.c_longlong), ("eof", ctypes.c_longlong),
                    ("links", wintypes.DWORD), ("delete_pending", ctypes.c_ubyte),
                    ("directory", ctypes.c_ubyte)]

    class Tag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    class FileId(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_ulonglong), ("identity", ctypes.c_ubyte * 16)]

    class Compression(ctypes.Structure):
        _fields_ = [("size", ctypes.c_longlong), ("format", wintypes.WORD),
                    ("unit", ctypes.c_ubyte), ("chunk", ctypes.c_ubyte),
                    ("cluster", ctypes.c_ubyte), ("reserved", ctypes.c_ubyte * 3)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    query = kernel.GetFileInformationByHandleEx
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    query.restype = wintypes.BOOL
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    # OPEN_EXISTING, shared read/write/delete; open the reparse point itself.
    handle = create(str(path), 0x80, 7, None, 3, 0x00200000, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        return None
    try:
        tag, standard, identity = Tag(), Standard(), FileId()
        for kind, value in ((9, tag), (1, standard), (18, identity)):
            if not query(handle, kind, ctypes.byref(value), ctypes.sizeof(value)):
                return None
        if tag.attributes & 0x400 or standard.directory or standard.delete_pending:
            return None
        if not info.st_ino or int.from_bytes(bytes(identity.identity), "little") != info.st_ino:
            return None
        if standard.eof != info.st_size:
            return None
        result = standard.allocation
        if tag.attributes & (0x800 | 0x200):  # compressed or sparse
            compressed = Compression()
            if not query(handle, 8, ctypes.byref(compressed), ctypes.sizeof(compressed)):
                return None
            result = compressed.size
        after = os.stat(path, follow_symlinks=False)
        if (after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns) != (
                info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns):
            return None
        return int(result) if result >= 0 else None
    finally:
        close(handle)


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


class ChangeTracker:
    def __init__(self, data_dir, config=None, *, clock=time.monotonic):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config = config or {}
        self.clock = clock
        self.db_path = self.data_dir / "changes.sqlite3"
        with self.db() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS roots (
                    path TEXT PRIMARY KEY, generation INTEGER NOT NULL DEFAULT 0,
                    baseline INTEGER, last_done REAL NOT NULL DEFAULT 0, started REAL,
                    scanning INTEGER NOT NULL DEFAULT 0, gaps INTEGER NOT NULL DEFAULT 0,
                    scanned INTEGER NOT NULL DEFAULT 0, summary TEXT, gap_types TEXT NOT NULL DEFAULT '{}');
                CREATE TABLE IF NOT EXISTS pending (
                    root TEXT NOT NULL, rel TEXT NOT NULL, position INTEGER NOT NULL DEFAULT 0,
                    stamp TEXT, PRIMARY KEY(root,rel));
                CREATE TABLE IF NOT EXISTS files (
                    root TEXT NOT NULL, generation INTEGER NOT NULL, rel TEXT NOT NULL,
                    size INTEGER NOT NULL, allocated INTEGER, identity TEXT NOT NULL, links INTEGER NOT NULL,
                    observed REAL NOT NULL, PRIMARY KEY(root,generation,rel));
                CREATE INDEX IF NOT EXISTS files_identity ON files(root,generation,identity);
                CREATE INDEX IF NOT EXISTS events_time ON events(ts);
                CREATE INDEX IF NOT EXISTS events_kind_time ON events(kind,ts);
                CREATE TABLE IF NOT EXISTS daily_changes (
                    day INTEGER NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    logical_delta INTEGER NOT NULL DEFAULT 0, logical_samples INTEGER NOT NULL DEFAULT 0,
                    allocated_delta INTEGER NOT NULL DEFAULT 0, allocated_samples INTEGER NOT NULL DEFAULT 0,
                    used_delta INTEGER NOT NULL DEFAULT 0, used_samples INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(day,kind,scope));
            """)
            # Serialize the read/ALTER pair with another tracker starting up.
            # A busy database fails the bounded probe instead of racing schema.
            c.execute("BEGIN IMMEDIATE")
            if "aggregated" not in {r[1] for r in c.execute("PRAGMA table_info(events)")}:
                c.execute("ALTER TABLE events ADD COLUMN aggregated INTEGER NOT NULL DEFAULT 0")
            if "allocation_version" not in {r[1] for r in c.execute("PRAGMA table_info(roots)")}:
                c.execute("ALTER TABLE roots ADD COLUMN allocation_version TEXT")

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.db_path, timeout=0.1)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def limit(self, name, default, low, high):
        value = float(self.config.get(name, default))
        if not math.isfinite(value):
            return default
        return max(low, min(high, value))

    def event(self, c, now, kind, payload):
        c.execute("INSERT INTO events(ts,kind,payload,aggregated) VALUES(?,?,?,1)",
                  (now, kind, json.dumps(payload)))
        self.aggregate_event(c, now, kind, payload)

    def aggregate_event(self, c, now, kind, payload):
        # Counts describe observed events, NOT every file write. Deltas remain
        # in their own scope and measurement domain; no cross-root/volume sum.
        scope = str(payload.get("path", "")) if kind == "file_changes" else str(payload.get("drive", "")) if kind == "disk_space" else ""
        values = []
        for field in ("logical_delta", "allocated_delta", "used_delta"):
            value = payload.get(field)
            valid = type(value) is int and ((kind == "disk_space" and field == "used_delta") or
                    (kind == "file_changes" and field != "used_delta" and payload.get("comparable") is True))
            if field == "allocated_delta" and (payload.get("allocation_version") != ALLOCATION_VERSION or
                                                payload.get("allocation_comparable") is not True):
                valid = False
            values.extend((value if valid else 0, int(valid)))
        c.execute("""INSERT INTO daily_changes VALUES(?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(day,kind,scope) DO UPDATE SET event_count=event_count+1,
            logical_delta=logical_delta+excluded.logical_delta, logical_samples=logical_samples+excluded.logical_samples,
            allocated_delta=allocated_delta+excluded.allocated_delta, allocated_samples=allocated_samples+excluded.allocated_samples,
            used_delta=used_delta+excluded.used_delta, used_samples=used_samples+excluded.used_samples""",
                  (int(now // 86400), kind, scope, 1, *values))

    def record_processes(self, snapshot, *, now):
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            prior = c.execute("SELECT value FROM meta WHERE key='process_snapshot'").fetchone()
            previous = json.loads(prior[0]) if prior else None
            result = {"sampled_at": snapshot["sampled_at"], "baseline": previous is None,
                      "process_count": len(snapshot["processes"]), "changes": [], "started": 0, "exited": 0}
            # Do not compare against future/repeated snapshots or across a broken cadence.
            gap = now - previous["time"] if previous else 0
            comparable = previous is not None and 0 < gap <= 300
            result.update(interval_sec=gap, comparable=comparable)
            if comparable:
                changes = process_changes(previous["processes"], snapshot["processes"],
                                          threshold=self.limit("change_memory_mb", 128, 1, 65536) * MIB)
                result["changes"] = [r for r in changes if r["kind"] != "changed" or
                                     r["working_set_delta"] or r["private_delta"]][:20]
                result["started"] = sum(r["kind"] == "started" for r in changes)
                result["exited"] = sum(r["kind"] == "exited" for r in changes)
                result["physical_used_delta"] = snapshot["physical_used"] - previous["physical_used"]
                commit = snapshot.get("commit_used")
                previous_commit = previous.get("commit_used")
                private_delta = sum(r["private_delta"] or 0 for r in changes)
                result["process_private_delta"] = private_delta
                result["private_counter_missing"] = sum(r["private_delta"] is None for r in changes)
                result["commit_delta"] = None if commit is None or previous_commit is None else commit - previous_commit
                # This is a non-reconciled counter difference, NOT measured kernel/cache growth.
                result["commit_unreconciled_delta"] = (None if result["commit_delta"] is None else
                                                       result["commit_delta"] - private_delta)
                significant = [r for r in changes if r["significant"]]
                if significant:
                    self.event(c, now, "process_memory", {"interval_sec": gap, "processes": significant[:12],
                                                         "count": len(significant)})
                lifecycle = [r for r in changes if r["kind"] in ("started", "exited")]
                if lifecycle:
                    self.event(c, now, "process_lifecycle", {"started": result["started"], "exited": result["exited"],
                                                            "processes": lifecycle[:12], "count": len(lifecycle)})
                old_disks = previous.get("disks", {})
                result["disk_changes"] = [{"drive": drive, "used_delta": old_disks[drive] - free,
                                           "attribution": "not_attributed"}
                                          for drive, free in snapshot.get("disks", {}).items() if drive in old_disks]
                for disk in result["disk_changes"]:
                    if abs(disk["used_delta"]) >= self.limit("change_disk_mb", 256, 1, 1048576) * MIB:
                        self.event(c, now, "disk_space", dict(disk, interval_sec=gap))
            if previous is None or now > previous["time"]:
                c.execute("INSERT OR REPLACE INTO meta VALUES('process_snapshot',?)",
                          (json.dumps(dict(snapshot, time=now)),))
                c.execute("INSERT OR REPLACE INTO meta VALUES('process_summary',?)", (json.dumps(result),))
            return result

    def configure_roots(self, paths):
        roots, rejected = normalize_roots(paths)
        # Contain accidental giant configurations; the collector never scans a whole volume.
        if len(roots) > 16:
            raise ValueError("at most 16 disjoint local roots are supported")
        for root in roots:
            if Path(root).parent == Path(root) or os.path.normcase(str(self.data_dir)) == root:
                raise ValueError("volume roots and the tracker data directory are not valid watch roots")
        with self.db() as c:
            existing = [r[0] for r in c.execute("SELECT path FROM roots")]
            for root in existing:
                if root not in roots:
                    for table, column in (("pending", "root"), ("files", "root"), ("roots", "path")):
                        c.execute(f"DELETE FROM {table} WHERE {column}=?", (root,))
            for root in roots:
                c.execute("INSERT OR IGNORE INTO roots(path) VALUES(?)", (root,))
        return rejected

    def gap(self, c, root, kind):
        row = c.execute("SELECT gap_types FROM roots WHERE path=?", (root,)).fetchone()
        counts = json.loads(row[0])
        counts[kind] = counts.get(kind, 0) + 1
        c.execute("UPDATE roots SET gaps=gaps+1,gap_types=? WHERE path=?", (json.dumps(counts), root))

    def scan(self, *, now, light, disks, budget_sec=0.3, entry_budget=500, resource_policy=None):
        if isinstance(resource_policy, dict) and resource_policy.get("mode") == "resource-v2":
            resources = resource_policy.get("resources") or {}
            eligible = all(isinstance(resources.get(name), dict) and
                           resources[name].get("level") in ("NORMAL", "ATTENTION", "HIGH")
                           for name in ("cpu", "disk_space", "disk_queue", "disk_latency"))
        else:
            eligible = light in ("GREEN", "YELLOW")
        if not eligible:
            return "paused_load"
        # Caller supplies fresh status only. Work remains resumable across collector ticks.
        deadline = self.clock() + budget_sec
        interval = self.limit("change_scan_interval_sec", 600, 30, 86400)
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            # Rotate roots so a large temp directory cannot starve a small database directory.
            rows = c.execute("SELECT * FROM roots ORDER BY last_done,path").fetchall()
            cursor = c.execute("SELECT value FROM meta WHERE key='scan_cursor'").fetchone()
            if rows and cursor:
                offset = next((i + 1 for i, r in enumerate(rows) if r["path"] == cursor[0]), 0) % len(rows)
                rows = rows[offset:] + rows[:offset]
            for root in rows:
                if self.clock() >= deadline or entry_budget <= 0:
                    break
                path = root["path"]
                c.execute("INSERT OR REPLACE INTO meta VALUES('scan_cursor',?)", (path,))
                if not root["scanning"]:
                    if root["last_done"] and now - root["last_done"] < interval:
                        continue
                    gen = root["generation"] + 1
                    c.execute("UPDATE roots SET generation=?,scanning=1,started=?,gaps=0,scanned=0,gap_types='{}',allocation_version=? WHERE path=?", (gen, now, ALLOCATION_VERSION, path))
                    c.execute("INSERT OR REPLACE INTO pending(root,rel) VALUES(?,'')", (path,))
                else:
                    gen = root["generation"]
                entry_budget = self.scan_directory(c, path, gen, now, deadline, entry_budget)
                if not c.execute("SELECT 1 FROM pending WHERE root=? LIMIT 1", (path,)).fetchone():
                    self.finish_root(c, path, gen, now, disks)
        return "running"

    def scan_directory(self, c, root, gen, now, deadline, remaining):
        task = c.execute("SELECT * FROM pending WHERE root=? ORDER BY rel LIMIT 1", (root,)).fetchone()
        if not task:
            return remaining
        rel = task["rel"]
        folder = os.path.join(root, rel)
        max_entries = int(self.limit("change_max_entries_per_directory", 10000, 100, 50000))
        max_files = int(self.limit("change_max_files_per_root", 50000, 100, 200000))
        position = task["position"]
        finished = False
        try:
            info = os.stat(folder, follow_symlinks=False)
            if is_link(info):
                self.gap(c, root, "reparse_skipped")
                finished = True
            elif task["stamp"] and task["stamp"] != str(info.st_mtime_ns):
                # Directory entries changed while paused. Never infer deletions from it.
                self.gap(c, root, "directory_changed_during_scan")
                finished = True
            else:
                c.execute("UPDATE pending SET stamp=? WHERE root=? AND rel=?", (str(info.st_mtime_ns), root, rel))
                count = c.execute("SELECT scanned FROM roots WHERE path=?", (root,)).fetchone()[0]
                with os.scandir(folder) as entries:
                    for index, entry in enumerate(entries):
                        # Bound the cost of replaying a directory cursor too.
                        if self.clock() >= deadline:
                            break
                        if index < position:
                            continue
                        if remaining <= 0:
                            break
                        if index >= max_entries or count >= max_files:
                            self.gap(c, root, "entry_limit")
                            finished = True
                            if count >= max_files:
                                c.execute("DELETE FROM pending WHERE root=?", (root,))
                            break
                        remaining -= 1
                        count += 1
                        position = index + 1
                        entry_rel = os.path.join(rel, entry.name)
                        try:
                            # os.stat (not DirEntry.stat) gives reliable Windows file identities.
                            info = os.stat(entry.path, follow_symlinks=False)
                            if is_link(info):
                                self.gap(c, root, "reparse_skipped")
                            elif stat.S_ISDIR(info.st_mode):
                                if len(Path(entry_rel).parts) <= 12:
                                    c.execute("INSERT OR IGNORE INTO pending(root,rel) VALUES(?,?)", (root, entry_rel))
                                else:
                                    self.gap(c, root, "depth_limit")
                            elif stat.S_ISREG(info.st_mode):
                                allocated = allocated_size(entry.path, info)
                                if allocated is None:
                                    self.gap(c, root, "allocated_size_unavailable")
                                identity = f"{info.st_dev}:{info.st_ino}" if info.st_ino else "path:" + entry_rel
                                c.execute("INSERT OR REPLACE INTO files VALUES(?,?,?,?,?,?,?,?)",
                                          (root, gen, entry_rel, info.st_size, allocated, identity, info.st_nlink, now))
                        except OSError as exc:
                            self.gap(c, root, type(exc).__name__)
                    else:
                        finished = True
                c.execute("UPDATE roots SET scanned=? WHERE path=?", (count, root))
        except OSError as exc:
            self.gap(c, root, type(exc).__name__)
            finished = True
        if finished:
            c.execute("DELETE FROM pending WHERE root=? AND rel=?", (root, rel))
        else:
            c.execute("UPDATE pending SET position=? WHERE root=? AND rel=?", (position, root, rel))
        return remaining

    def finish_root(self, c, root, gen, now, disks):
        state = c.execute("SELECT * FROM roots WHERE path=?", (root,)).fetchone()
        old = json.loads(state["summary"]) if state["summary"] else None
        totals = c.execute("""SELECT COALESCE(SUM(size),0),SUM(allocated),COUNT(*),COALESCE(MAX(links),0),COUNT(allocated)
            FROM (SELECT MAX(size) size,MAX(allocated) allocated,MAX(links) links FROM files
                  WHERE root=? AND generation=? GROUP BY identity)""", (root, gen)).fetchone()
        drive = Path(root).drive.upper()
        summary = dict(path=root, started_at=state["started"], completed_at=now,
                       coverage="partial" if state["gaps"] else "complete_rolling_scan",
                       gap_types=json.loads(state["gap_types"]), files=totals[2], logical_bytes=totals[0],
                       allocated_bytes=(0 if totals[2] == 0 else totals[1]) if totals[2] == totals[4] else None,
                       allocation_version=state["allocation_version"] or "legacy_or_mixed",
                       allocation_comparable=False, hardlinks_present=totals[3] > 1,
                       drive=drive, drive_free=disks.get(drive), changes=[], comparable=False)
        if state["allocation_version"] != ALLOCATION_VERSION:
            summary["allocated_bytes"] = None  # an interrupted legacy scan mixes measurement domains
        if old:
            complete = old["coverage"] == summary["coverage"] == "complete_rolling_scan"
            summary["comparable"] = complete
            summary["interval_from"] = old["completed_at"]
            baseline = state["baseline"]
            threshold = self.limit("change_file_mb", 16, 0, 1048576) * MIB
            # Full joins are emulated so the Windows bundled SQLite version is sufficient.
            query = """SELECT n.rel,n.size-o.size delta,'resized' kind FROM files n JOIN files o
                ON n.root=o.root AND n.rel=o.rel WHERE n.root=? AND n.generation=? AND o.generation=? AND n.size!=o.size"""
            parameters = [root, gen, baseline]
            if complete:
                for a, b, kind, sign in [(gen, baseline, "added", 1), (baseline, gen, "removed", -1)]:
                    query += """ UNION ALL SELECT a.rel,a.size * ?,? FROM files a
                        WHERE a.root=? AND a.generation=? AND NOT EXISTS
                        (SELECT 1 FROM files b WHERE b.root=a.root AND b.generation=? AND b.rel=a.rel)"""
                    parameters.extend([sign, kind, root, a, b])
            # Keep Python memory bounded even when every inventoried file changed.
            summary["changed_file_count"] = c.execute("SELECT COUNT(*) FROM (" + query + ")", parameters).fetchone()[0]
            summary["changes"] = [dict(r) for r in c.execute(
                "SELECT * FROM (" + query + ") WHERE ABS(delta)>=? ORDER BY ABS(delta) DESC,rel LIMIT 20",
                parameters + [threshold])]
            if complete:
                summary["logical_delta"] = totals[0] - old["logical_bytes"]
                summary["allocation_comparable"] = (old.get("allocation_version") == summary["allocation_version"] == ALLOCATION_VERSION)
                if summary["allocation_comparable"] and summary["allocated_bytes"] is not None and old["allocated_bytes"] is not None:
                    summary["allocated_delta"] = summary["allocated_bytes"] - old["allocated_bytes"]
                if (summary.get("allocated_delta") is not None and old.get("drive_free") is not None
                        and summary["drive_free"] is not None and not summary["hardlinks_present"] and not old["hardlinks_present"]):
                    summary["drive_used_delta"] = old["drive_free"] - summary["drive_free"]
                    summary["outside_root_or_unreconciled_delta"] = summary["drive_used_delta"] - summary["allocated_delta"]
            if summary["changes"] or max(abs(summary.get("logical_delta", 0)), abs(summary.get("allocated_delta", 0))) >= self.limit("change_directory_mb", 64, 1, 1048576) * MIB:
                self.event(c, now, "file_changes", summary)
        c.execute("UPDATE roots SET baseline=?,last_done=?,scanning=0,summary=? WHERE path=?",
                  (gen, now, json.dumps(summary), root))
        c.execute("DELETE FROM files WHERE root=? AND generation!=?", (root, gen))

    def retain_history(self, c, now):
        """Independent quotas; transactionally compact each legacy event once.

        Old rows are migrated in bounded batches and cannot be deleted before
        aggregation. A temporarily exceeded cap during backfill is exported.
        """
        for row in c.execute("SELECT id,ts,kind,payload FROM events WHERE aggregated=0 ORDER BY id LIMIT 500").fetchall():
            self.aggregate_event(c, row["ts"], row["kind"], json.loads(row["payload"]))
            c.execute("UPDATE events SET aggregated=1 WHERE id=?", (row["id"],))
        prior = c.execute("SELECT value FROM meta WHERE key='retention_totals'").fetchone()
        totals = json.loads(prior[0]) if prior else {}
        result = {}
        for bucket, condition, days_default, cap_default in (
                ("disk", "kind IN ('disk_space','file_changes')", 30, 20000),
                ("process", "kind NOT IN ('disk_space','file_changes')", 7, 5000)):
            days = int(self.limit(f"change_{bucket}_retention_days", days_default, 1, 365))
            cap = int(self.limit(f"change_{bucket}_max_events", cap_default, 40, 100000))
            expired = c.execute(f"DELETE FROM events WHERE {condition} AND aggregated=1 AND ts<?",
                                (now - days * 86400,)).rowcount
            # Ordering by time handles old imported/backfilled rows faithfully.
            capped = c.execute(f"""DELETE FROM events WHERE {condition} AND aggregated=1 AND id NOT IN
                (SELECT id FROM events WHERE {condition} ORDER BY ts DESC,id DESC LIMIT ?)""", (cap,)).rowcount
            count, oldest, newest = c.execute(f"SELECT COUNT(*),MIN(ts),MAX(ts) FROM events WHERE {condition}").fetchone()
            old = totals.get(bucket, {})
            saved = dict(pruned_age_total=old.get("pruned_age_total", 0) + expired,
                         pruned_cap_total=old.get("pruned_cap_total", 0) + capped)
            totals[bucket] = saved
            result[bucket] = dict(days=days, max_events=cap, count=count, oldest_at=oldest,
                                  newest_at=newest, cap_reached=count >= cap or capped > 0,
                                  pruned_age_this_export=expired, pruned_cap_this_export=capped, **saved)
        days = int(self.limit("change_daily_retention_days", 90, 1, 730))
        cap = int(self.limit("change_daily_max_rows", 20000, 100, 100000))
        expired = c.execute("DELETE FROM daily_changes WHERE day<?", (int(now // 86400) - days + 1,)).rowcount
        capped = c.execute("""DELETE FROM daily_changes WHERE rowid NOT IN
            (SELECT rowid FROM daily_changes ORDER BY day DESC,rowid DESC LIMIT ?)""", (cap,)).rowcount
        count, oldest, newest = c.execute("SELECT COUNT(*),MIN(day),MAX(day) FROM daily_changes").fetchone()
        old = totals.get("daily", {})
        saved = dict(pruned_age_total=old.get("pruned_age_total", 0) + expired,
                     pruned_cap_total=old.get("pruned_cap_total", 0) + capped)
        totals["daily"] = saved
        result["daily"] = dict(days=days, max_rows=cap, count=count, oldest_utc_day=oldest,
                               newest_utc_day=newest, cap_reached=count >= cap or capped > 0,
                               pruned_age_this_export=expired, pruned_cap_this_export=capped, **saved)
        result["aggregation_backlog"] = c.execute("SELECT COUNT(*) FROM events WHERE aggregated=0").fetchone()[0]
        result["semantics"] = "Observed threshold events only; daily rows replace detail, never add them to raw events. Keep each kind/scope separate; no session attribution. UTC day is event completion day, not allocation time."
        result["historical_gaps"] = "Pre-migration pruning is unknown and cannot be reconstructed. Caps can shorten retention; unaggregated legacy rows temporarily exceed caps until bounded backfill finishes."
        c.execute("INSERT OR REPLACE INTO meta VALUES('retention_totals',?)", (json.dumps(totals),))
        return result

    def export(self, *, now, scan_state, rejected):
        with self.db() as c:
            # Claim backfill rows and prune/update counters in one serialized
            # transaction, so concurrent exporters cannot aggregate twice.
            c.execute("BEGIN IMMEDIATE")
            retention = self.retain_history(c, now)
            process = c.execute("SELECT value FROM meta WHERE key='process_summary'").fetchone()
            roots = []
            for row in c.execute("SELECT * FROM roots ORDER BY path"):
                roots.append(dict(path=row["path"], scanning=bool(row["scanning"]), scanned_entries=row["scanned"],
                                  current_gaps=json.loads(row["gap_types"]),
                                  last_scan=json.loads(row["summary"]) if row["summary"] else None))
            events = [dict(id=r["id"], ts=r["ts"], kind=r["kind"], **json.loads(r["payload"]))
                      for r in c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 40")]
            disk_events = [dict(id=r["id"], ts=r["ts"], kind=r["kind"], **json.loads(r["payload"]))
                           for r in c.execute("SELECT * FROM events WHERE kind IN ('disk_space','file_changes') ORDER BY ts DESC,id DESC LIMIT 40")]
            daily = [dict(r) for r in c.execute("SELECT * FROM daily_changes ORDER BY day DESC,kind,scope LIMIT 120")]
            payload = dict(generated_at=now, scan_state=scan_state, rejected_roots=rejected,
                           processes=json.loads(process[0]) if process else None, roots=roots, events=events,
                           disk_events=disk_events, daily_aggregates=daily, retention=retention,
                           export_limits=dict(events=40, disk_events=40, daily_aggregates=120))
        atomic_json(self.data_dir / "changes.json", payload)
        return payload
