"""Read-only companion to Guardian main. Keep a small on-disk process history for ResourceTimeout evidence.

Run with the user's Python: python -I guardian/incident.py watch
Evidence: ~/.resource-sentinel/guardian/incidents/ResourceTimeout-YYYYMMDD-HHMM/.
"""
import argparse
import collections
import contextlib
import ctypes as ct
import datetime as dt
import json
import logging
import logging.handlers
import math
import os
from pathlib import Path
import re
import sqlite3
import struct
import sys
import threading
import time
import xml.etree.ElementTree as ET
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guardian import apps, ledger, winjob
from guardian.client import home_dir

INTERVAL = 5
WINDOW = 300
RING_ROWS = 360  # 30 minutes at 5 s. Count rows so pre-reset measurements survive a long shutdown.
RING_BYTES = 32 << 20
DEFAULT_OUT = home_dir().parent / "incidents"
DUMP_ROOT = Path(os.environ["ProgramData"]) / "GuardianIncidentCapture"
CHANNEL = "Microsoft-Windows-WerKernel/Operational"
DUMP_NAME = re.compile(r"(ResourceTimeout-\d{8}-\d{4})(?:-\d+)?\.dmp", re.I)
LOG = logging.getLogger("incident")
FILETIME_EPOCH = 116444736000000000
# x64 SYSTEM_PROCESS_INFORMATION (also used by apps._process_times). The 64-bit birth FILETIME distinguishes
# PID reuse. The last fields are working set, private bytes, logical read and write transfer bytes.
SPI = struct.Struct("<I28xqqqH6xQ8xQQ48xQ48xQ24xQQ")
Process = collections.namedtuple("Process", "ppid born image cpu ws private reads writes")


def process_snapshot():
    if ct.sizeof(ct.c_void_p) != 8:
        raise RuntimeError("incident sampling requires 64-bit Python")
    size = 4 << 20
    while size <= 256 << 20:
        buf, needed = ct.create_string_buffer(size), ct.c_ulong()
        result = apps._ntdll.NtQuerySystemInformation(5, buf, size, ct.byref(needed)) & 0xffffffff
        if result == 0:
            break
        if result != 0xc0000004:
            raise OSError(f"SystemProcessInformation returned {result:#x}")
        size = max(size * 2, needed.value + (1 << 20))
    else:
        raise OSError("process snapshot exceeded 256 MiB")
    rows, pos = {}, 0
    while True:
        step, born, user, kernel, length, ptr, pid, pp, ws, private, reads, writes = SPI.unpack_from(buf, pos)
        name = ct.wstring_at(ptr, length // 2) if length else ""
        rows[pid] = Process(pp, born, name, user + kernel, ws, private, reads, writes)
        if not step:
            return rows
        pos += step


# Only for passive consumers in the same process. Control and incident
# capture always take a fresh snapshot. Publish complete, immutable rows.
_shared = None
_snapshot_lock = threading.Lock()


def shared_snapshot(*, fresh=False):
    global _shared
    from types import MappingProxyType
    with _snapshot_lock:
        now = time.monotonic()
        if not fresh and _shared is not None and 0 <= now - _shared[0] <= .1:
            return _shared
        result = MappingProxyType(process_snapshot())
        _shared = (now, result)
        return _shared


def readonly(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
    db.execute("PRAGMA query_only=ON")
    return db


class SessionReader:
    """Reuse the page cache, never a transaction or an earlier session list."""
    db = None
    identity = None

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def latest(self, path):
        try:
            st = path.stat()
            identity = (st.st_dev, st.st_ino, st.st_ctime_ns)
            if self.db is None or self.identity != identity or not st.st_ino:
                self.close()
                self.db = readonly(path)
                self.identity = identity
            with contextlib.closing(self.db.execute(
                    "SELECT sessions FROM samples ORDER BY t DESC LIMIT 1")) as cursor:
                return cursor.fetchone()
        except (OSError, sqlite3.Error):
            self.close()
            raise


def job_members(main, reader=None):
    """Look up only named Antigravity jobs from main's latest sample. A missing name can be a normal job exit."""
    members = {}
    try:
        with (contextlib.closing(SessionReader()) if reader is None else contextlib.nullcontext(reader)) as source:
            last = source.latest(main / "guardian.sqlite3")
        names = json.loads(last[0]) if last and last[0] else {}
    except (OSError, sqlite3.Error, ValueError) as exc:
        return members, str(exc)
    for key in names:
        if not key.startswith("antigravity/"):
            continue
        for kind in ("d", "s"):
            try:
                job = winjob.Job.open(f"{main.name}.{kind}." + key.replace("/", "."))
            except OSError:
                continue
            try:
                members.update((pid, key) for pid in job.pids())
            except OSError:
                pass
            finally:
                job.close()
    return members, None


def process_rows(table, daemon, members, previous, elapsed):
    """Track live ancestry, confirmed job members, and previously identified descendants whose parent exited."""
    owners, children = {}, collections.defaultdict(list)
    for pid, p in table.items():
        parent = table.get(p.ppid)
        if p.ppid != pid and parent and parent.born <= p.born:
            children[p.ppid].append(pid)
        if p.image.lower() in ("antigravity.exe", "agy.exe") or pid in members:
            owners[pid] = "antigravity"
        elif pid == daemon.get("pid") and p.image.lower() in ("python.exe", "pythonw.exe") and (
                p.born - FILETIME_EPOCH) / 1e7 <= daemon.get("started", 0):
            owners[pid] = "guardian"
        elif pid == os.getpid():
            owners[pid] = "incident-sampler"
        elif (pid, p.born) in previous:
            owners[pid] = previous[pid, p.born][0]
    queue = collections.deque(owners)
    while queue:
        pid = queue.popleft()
        for child in children[pid]:
            if child not in owners:
                owners[child] = owners[pid]
                queue.append(child)
    current, rows = {}, []
    for pid, owner in owners.items():
        p = table[pid]
        old = previous.get((pid, p.born))
        cores = None
        if old and 0 < elapsed <= INTERVAL * 2 and p.cpu >= old[1]:
            cores = round((p.cpu - old[1]) / 1e7 / elapsed, 4)
        current[pid, p.born] = owner, p.cpu
        rows.append({"pid": pid, "ppid": p.ppid, "created_filetime": p.born, "image": p.image, "group": owner,
                     "job": members.get(pid), "cpu_100ns": p.cpu, "cpu_cores": cores, "private_bytes": p.private,
                     "working_set_bytes": p.ws, "read_bytes": p.reads, "write_bytes": p.writes})
    return current, rows


def pack(value):
    return zlib.compress(json.dumps(value, separators=(",", ":")).encode(), level=1)


def ring_db(out):
    out.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(out / "ring.sqlite3", timeout=5)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS samples(t REAL PRIMARY KEY, data BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS cases(name TEXT PRIMARY KEY, exported REAL);
        CREATE TABLE IF NOT EXISTS events(name TEXT, t REAL, id INTEGER, record INTEGER, xml TEXT,
                                          PRIMARY KEY(name,t,id,record));
        CREATE TABLE IF NOT EXISTS receipts(stem TEXT PRIMARY KEY, name TEXT NOT NULL, mtime INTEGER, json TEXT);
        CREATE TABLE IF NOT EXISTS health(key TEXT PRIMARY KEY, value TEXT);
    """)
    return db


def take_sample(db, main, previous, elapsed, reader=None):
    t = time.time()
    try:
        daemon = json.loads((main / "daemon.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        daemon = {}
    members, lookup_error = job_members(main, reader)
    table = process_snapshot()
    current, rows = process_rows(table, daemon, members, previous, elapsed)
    data = {"t": t, "elapsed_seconds": elapsed, "processes": rows, "guardian_pid": daemon.get("pid"),
            "job_lookup_error": lookup_error}
    body = pack(data)
    with db:
        db.execute("INSERT OR REPLACE INTO samples VALUES(?,?)", (t, body))
        db.execute("DELETE FROM samples WHERE t <= (SELECT t FROM samples ORDER BY t DESC LIMIT 1 OFFSET ?)",
                   (RING_ROWS,))
        if db.execute("SELECT total(length(data)) FROM samples").fetchone()[0] > RING_BYTES:
            db.execute("""DELETE FROM samples WHERE t IN (SELECT t FROM
                (SELECT t,sum(length(data)) OVER (ORDER BY t DESC) AS retained_bytes FROM samples)
                WHERE retained_bytes>?) AND t<(SELECT max(t) FROM samples)""", (RING_BYTES,))
    return current


def utc(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def event_xml(since):
    """Query the small local operational log in-process. No shell, WMI collector or persistent ETW session."""
    api = ct.WinDLL("wevtapi", use_last_error=True)
    h, u, p = ct.c_void_p, ct.c_uint32, ct.POINTER
    def bind(name, result, *args):
        fn = getattr(api, name)
        fn.restype, fn.argtypes = result, args
        return fn
    query = bind("EvtQuery", h, h, ct.c_wchar_p, ct.c_wchar_p, u)
    nxt = bind("EvtNext", ct.c_int, h, u, p(h), u, u, p(u))
    render = bind("EvtRender", ct.c_int, h, h, u, u, h, p(u), p(u))
    close = bind("EvtClose", ct.c_int, h)
    xpath = (f"*[System[(EventID=1001 or EventID=1002) and TimeCreated[@SystemTime >= '{utc(since)}']] "
             "and EventData[Data[@Name='ComponentName']='ResourceTimeout']]")
    stream = query(None, CHANNEL, xpath, 1)
    if not stream:
        raise ct.WinError(ct.get_last_error())
    try:
        event, count = h(), u()
        while nxt(stream, 1, ct.byref(event), 2000, 0, ct.byref(count)):
            try:
                need, props = u(), u()
                render(None, event, 1, 0, None, ct.byref(need), ct.byref(props))
                if not need.value:
                    raise ct.WinError(ct.get_last_error())
                buf = ct.create_unicode_buffer((need.value + 1) // 2)
                if not render(None, event, 1, ct.sizeof(buf), buf, ct.byref(need), ct.byref(props)):
                    raise ct.WinError(ct.get_last_error())
                yield buf.value
            finally:
                close(event)
        if ct.get_last_error() != 259:  # ERROR_NO_MORE_ITEMS
            raise ct.WinError(ct.get_last_error())
    finally:
        close(stream)


def parse_event(xml):
    e = ET.fromstring(xml)
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    system = e.find(ns + "System")
    if system is None or system.find(ns + "Provider").get("Name") != "Microsoft-Windows-WerKernel":
        return None
    values = {v.get("Name"): v.text for v in e.findall(f"{ns}EventData/{ns}Data")}
    if values.get("ComponentName") != "ResourceTimeout":
        return None
    kind = int(system.findtext(ns + "EventID"))
    t = dt.datetime.fromisoformat(system.find(ns + "TimeCreated").get("SystemTime").replace("Z", "+00:00")).timestamp()
    record = int(system.findtext(ns + "EventRecordID"))
    if kind == 1001:
        name = dt.datetime.fromtimestamp(t).strftime("ResourceTimeout-%Y%m%d-%H%M")
        if int(values.get("Status") or "-1", 0) != 0 or int(values.get("GrantedPolicy") or "0", 0) <= 0:
            name += f"-no-dump-{record}"
    elif kind == 1002 and DUMP_NAME.fullmatch(values.get("ReportId") or ""):
        name = "ResourceTimeout-" + values["ReportId"][16:-4]
    else:
        return None
    return name, t, kind, record, xml


def register(db, xml):
    event = parse_event(xml)
    if not event:
        return False
    name, t, kind, record, xml = event
    with db:
        if db.execute("SELECT 1 FROM events WHERE t=? AND id=? AND record=?", (t, kind, record)).fetchone():
            return False
        if kind == 1001 and "-no-dump-" not in name:
            waiting = db.execute("""SELECT r.name FROM receipts r WHERE (r.stem=? OR r.stem GLOB ?)
                AND NOT EXISTS(SELECT 1 FROM events e WHERE e.name=r.name AND e.id=1001)
                ORDER BY r.stem LIMIT 1""", (name, name+"-[0-9]*")).fetchone()
            if waiting:
                name = waiting[0]
            elif db.execute("SELECT 1 FROM events WHERE name=? AND id=1001", (name,)).fetchone():
                name += f"-request-{record}"
        if kind == 1002:
            # Windows can suffix a dump name when two requests share a minute. Associate a submit with the
            # oldest outstanding successful request in that named minute. Keep the original filename in evidence.
            prefix = DUMP_NAME.fullmatch(name + ".dmp").group(1)
            request = db.execute("""SELECT a.name FROM events a WHERE a.id=1001 AND a.t<=?
                AND (a.name=? OR a.name GLOB ?) AND NOT EXISTS
                (SELECT 1 FROM events b WHERE b.name=a.name AND b.id=1002) ORDER BY a.t LIMIT 1""",
                                 (t, prefix, prefix + "-request-*")).fetchone()
            receipt = db.execute("SELECT name FROM receipts WHERE stem=?", (name,)).fetchone()
            if receipt or request:
                name = (receipt or request)[0]
        db.execute("INSERT INTO events VALUES(?,?,?,?,?)", (name, t, kind, record, xml))
        db.execute("INSERT INTO cases VALUES(?,NULL) ON CONFLICT(name) DO UPDATE SET exported=NULL", (name,))
    return True


def discover_receipts(db, folder):
    """The keeper leaves a non-sensitive durable notice as soon as the file is pinned. WER can be lost in a reset."""
    if not folder.is_dir():
        return
    for file in folder.glob("ResourceTimeout-*.json"):
        match = DUMP_NAME.fullmatch(file.stem + ".dmp")
        if not match:
            continue
        stat = file.stat()
        old = db.execute("SELECT name,mtime FROM receipts WHERE stem=?", (file.stem,)).fetchone()
        if old and old[1] == stat.st_mtime_ns:
            continue
        if stat.st_size > 65536:
            LOG.warning("Oversized dump receipt: %s", file.name)
            continue
        # The keeper updates notices with atomic rename. Do not consume unrelated marker files.
        notice = json.loads(file.read_text(encoding="utf-8-sig"))
        if notice.get("source_name") != file.stem + ".dmp":
            continue
        prefix = match.group(1)
        name = old[0] if old else file.stem
        if not old:
            candidates = list(db.execute("""SELECT name,id,xml FROM events WHERE
                (name=? OR name GLOB ?) AND name NOT GLOB '*-no-dump-*' ORDER BY t""", (prefix, prefix+"-*")))
            matched = [key for key, kind, xml in candidates if kind == 1002 and parse_event(xml)[0] == file.stem]
            if matched:
                name = matched[0]
            else:
                for key, kind, _ in candidates:
                    if kind == 1001 and not db.execute("SELECT 1 FROM receipts WHERE name=?", (key,)).fetchone():
                        name = key
                        break
        with db:
            db.execute("INSERT OR REPLACE INTO receipts VALUES(?,?,?,?)",
                       (file.stem, name, stat.st_mtime_ns, json.dumps(notice)))
            db.execute("INSERT INTO cases VALUES(?,NULL) ON CONFLICT(name) DO UPDATE SET exported=NULL", (name,))


def coverage(times, lo, hi, cadence):
    gaps, previous = [], lo
    for t in sorted(times):
        if t - previous > 2 * cadence:
            gaps.append([utc(previous), utc(t)])
        previous = t
    if hi - previous > 2 * cadence:
        gaps.append([utc(previous), utc(hi)])
    return {"samples": len(times), "gaps_over_seconds": 2 * cadence, "gaps_utc": gaps}


def copy_guardian(dst, path, lo, hi):
    with contextlib.closing(readonly(path)) as src:
        src.execute("BEGIN")
        for rows in (ledger.Ledger._archived(src, lo, hi), ledger.Ledger._live(src, lo, hi)):
            dst.executemany("INSERT OR REPLACE INTO guardian VALUES(?,?)",
                            ((r["t"], json.dumps(r, separators=(",", ":"))) for r in rows))
        src.row_factory = sqlite3.Row
        for table, key, columns, condition in (
                ("decisions", "id", "*", "t BETWEEN ? AND ?"),
                ("runs", "run_id", "run_id,provider,session,cls,state,t_request,t_start,t_end,pid,exit_code,"
                 "cpu_s,peak_commit_bytes,coverage", "COALESCE(t_end,?) >= ? AND t_request <= ?")):
            args = (lo, hi) if table == "decisions" else (hi, lo, hi)
            dst.executemany(f"INSERT OR REPLACE INTO {table} VALUES(?,?)",
                            ((r[key], json.dumps(dict(r), separators=(",", ":")))
                             for r in src.execute(f"SELECT {columns} FROM {table} WHERE {condition}", args)))


def filename_time(name):
    base = re.match(r"ResourceTimeout-\d{8}-\d{4}", name).group()
    return dt.datetime.strptime(base, "ResourceTimeout-%Y%m%d-%H%M").timestamp()


def bounds(name, created):
    anchor = created if created is not None else filename_time(name)
    # A filename has minute precision. Keep the whole possible event minute when the creation event was lost.
    return anchor, anchor-WINDOW, anchor+WINDOW+(0 if created is not None else 60)


def export_case(ring, out, main, name, now):
    events = list(ring.execute("SELECT t,id,record,xml FROM events WHERE name=? ORDER BY t", (name,)))
    receipts = [json.loads(text) for text, in ring.execute("SELECT json FROM receipts WHERE name=?", (name,))]
    creates = [r[0] for r in events if r[1] == 1001]
    anchor, lo, hi = bounds(name, min(creates) if creates else None)
    dest = out / name
    dest.mkdir(exist_ok=True)
    error = None
    with contextlib.closing(sqlite3.connect(dest / "telemetry.sqlite3")) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS processes(t REAL PRIMARY KEY, json TEXT);
            CREATE TABLE IF NOT EXISTS guardian(t REAL PRIMARY KEY, json TEXT);
            CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY,json TEXT);
            CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,json TEXT);
            CREATE TABLE IF NOT EXISTS events(t REAL,id INTEGER,record INTEGER,xml TEXT,PRIMARY KEY(t,id,record));
        """)
        with db:
            db.executemany("INSERT OR REPLACE INTO events VALUES(?,?,?,?)", events)
            db.executemany("INSERT OR REPLACE INTO processes VALUES(?,?)",
                           ((t, zlib.decompress(blob).decode()) for t, blob in ring.execute(
                               "SELECT t,data FROM samples WHERE t BETWEEN ? AND ?", (lo, hi))))
            try:
                copy_guardian(db, main / "guardian.sqlite3", lo, hi)
            except (OSError, sqlite3.Error, ValueError, zlib.error) as exc:
                error = str(exc)
        visible_end = min(hi, now)
        report = {
            "case": name, "anchor_utc": utc(anchor), "anchor_source": "WerKernel 1001" if creates else "filename minute",
            "window_utc": [utc(lo), utc(hi)], "exported_at_utc": utc(now), "window_closed": now >= hi,
            "process_coverage": coverage([t for t, in db.execute("SELECT t FROM processes WHERE t BETWEEN ? AND ?",
                                                               (lo, visible_end))], lo, visible_end, INTERVAL),
            "guardian_coverage": coverage([t for t, in db.execute("SELECT t FROM guardian WHERE t BETWEEN ? AND ?",
                                                                (lo, visible_end))], lo, visible_end, 1),
            "guardian_read_error": error, "logical_processors": winjob.NCPU, "sample_interval_seconds": INTERVAL,
            "cpu_unit": "cores averaged since previous sample; null when the interval or identity is unavailable",
            "job_column": "Positive Windows named-job membership; null when absent from the sampled job lists.",
            "limits": "Polling can miss short-lived or detached processes. A stalled or unpowered machine may leave gaps.",
            "keeper_receipts": receipts,
            "dump_request": ("no_Windows_dump_granted" if "-no-dump-" in name else "granted" if creates
                             else "submission_event_only" if events else "keeper_receipt_only"),
            "reported_dump_files": [ET.fromstring(xml).findtext(".//{*}Data[@Name='ReportId']")
                                    for _, kind, _, xml in events if kind == 1002],
            "dump_directory": str(DUMP_ROOT / "dumps"),
        }
    temp = dest / "telemetry.json.tmp"
    with temp.open("w", encoding="utf-8") as fp:
        json.dump(report, fp, indent=2)
        fp.flush()
        os.fsync(fp.fileno())
    temp.replace(dest / "telemetry.json")
    with ring:
        ring.execute("UPDATE cases SET exported=? WHERE name=?", (now if not error else None, name))
    return report


def export_due(db, out, main, now):
    for name, last, created in db.execute("""SELECT c.name,c.exported,MIN(CASE WHEN e.id=1001 THEN e.t END)
            FROM cases c LEFT JOIN events e ON e.name=c.name GROUP BY c.name""").fetchall():
        _, _, hi = bounds(name, created)
        if last is None or last < hi <= now:
            export_case(db, out, main, name, now)


def event_loop(stop, out, main, signals):
    with contextlib.closing(ring_db(out)) as db:
        while not stop.is_set():
            try:
                now = time.time()
                previous = db.execute("SELECT value FROM health WHERE key='last_event_query'").fetchone()
                since = min(now - 86400, float(previous[0]) - WINDOW) if previous else now - 86400
                for xml in event_xml(since):
                    register(db, xml)
                with db:
                    db.execute("INSERT OR REPLACE INTO health VALUES('last_event_query',?)", (str(now),))
            except Exception:
                LOG.exception("Reading WerKernel events")
            try:
                discover_receipts(db, signals)
            except Exception:
                LOG.exception("Reading dump keeper receipts")
            try:
                export_due(db, out, main, time.time())
            except Exception:
                LOG.exception("Exporting ResourceTimeout evidence")
            stop.wait(30)


def watch(out, main, signals):
    import msvcrt
    out.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(out / "sampler.log", maxBytes=128*1024, backupCount=1)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    LOG.addHandler(handler)
    with (out / "watch.lock").open("a+b") as lock, contextlib.closing(ring_db(out)) as db:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        stop = threading.Event()
        thread = threading.Thread(target=event_loop, args=(stop, out, main, signals), daemon=True)
        thread.start()
        reader = SessionReader()
        previous, last = {}, time.monotonic()
        try:
            while True:
                tick = time.monotonic()
                try:
                    previous = take_sample(db, main, previous, tick - last, reader)
                    last = tick
                except Exception:
                    LOG.exception("Taking process sample")
                time.sleep(max(0, INTERVAL - (time.monotonic() - tick)))
        finally:
            stop.set()
            reader.close()
            thread.join(5)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--main", type=Path, default=home_dir())
    parser.add_argument("--signals", type=Path, default=DUMP_ROOT / "signals")
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("watch")
    actions.add_parser("status")
    actions.add_parser("sample", help="take one real process sample")
    replay = actions.add_parser("replay", help="replay saved WerKernel XML in an isolated output directory")
    replay.add_argument("xml", type=Path)
    args = parser.parse_args(argv)
    if args.action == "watch":
        watch(args.out, args.main, args.signals)
    elif args.action == "status":
        with contextlib.closing(readonly(args.out / "ring.sqlite3")) as db:
            print(json.dumps({"ring": db.execute("SELECT count(*),min(t),max(t) FROM samples").fetchone(),
                              "cases": list(db.execute("SELECT name,exported FROM cases")),
                              "health": dict(db.execute("SELECT key,value FROM health"))}, indent=2))
    else:
        if args.action == "replay" and args.out.resolve() == DEFAULT_OUT.resolve():
            parser.error("choose a separate --out directory for replay")
        with contextlib.closing(ring_db(args.out)) as db:
            if args.action == "sample":
                take_sample(db, args.main, {}, 0)
            else:
                xml = args.xml.read_bytes()
                if not parse_event(xml):
                    parser.error("XML does not describe a ResourceTimeout dump")
                register(db, ET.tostring(ET.fromstring(xml), encoding="unicode"))
                export_due(db, args.out, args.main, time.time())


if __name__ == "__main__":
    main()
