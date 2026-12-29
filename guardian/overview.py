"""On-demand summaries over existing data. No new polling or process enumeration."""
import json
import shutil
import sqlite3
import time
import zlib
from contextlib import closing
from pathlib import Path

from .ssd_split import summarize


def changes(home, state):
    """One bounded inventory step on demand, independent of the legacy database."""
    from . import inventory as module
    tracker = module.ChangeTracker(home / "inventory")
    rejected = tracker.configure_roots(module.default_roots())
    disk = state.get("disk") or {}
    idle = (0 <= time.time()-state["t"] < 10 and state["cpu_busy"] < .7
            and state["available_gib"] > 6 and disk.get("window")
            and disk["window"].get("busy",100) < 80 and not disk.get("error"))
    free = {d:shutil.disk_usage(d+"/").free for d in ("C:", "D:")}
    status = tracker.scan(now=time.time(), light="GREEN" if idle else "RED",
                          disks=free, budget_sec=.15, entry_budget=300)
    with tracker.db() as db:
        completed, total = db.execute("select count(baseline),count(*) from roots").fetchone()
        pending = db.execute("select count(*) from pending").fetchone()[0]
    return dict(status=status, rejected=len(rejected), baselines=completed, roots=total,
                pending_directories=pending, free_bytes=free)


def read(path, query, args=()):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=.3)) as db:
        db.row_factory = sqlite3.Row
        return [dict(r) for r in db.execute(query, args)]


def overview(home):
    now = time.time()
    result = {"as_of": now, "unavailable": []}
    legacy = home.parent / "admission"
    def add(key, fn):
        try:
            result[key] = fn()
        except (OSError, sqlite3.Error, KeyError, TypeError, ValueError, zlib.error, IndexError):
            result["unavailable"].append(key)

    def io():
        data = read(home / "ssd-split.sqlite3", "select data from minutes where t>=? order by t", (now-900,))
        rows = []
        totals = {}
        for row in data:
            series, logical = json.loads(zlib.decompress(row["data"]))
            rows.extend(r for r in series if r[0]>=now-900)
            for name, (_, count) in logical.items():
                totals[name] = totals.get(name,0)+count
        return dict(last_sample=rows[-1][0] if rows else None, physical=summarize(rows),
                    logical_write_MiB_by_bucket={k:round(v/2**20,2) for k,v in totals.items()})

    add("io_15min",io)
    add("sessions",lambda: read(home/"guardian.sqlite3",
        """select provider,session,count(*) runs,round(sum(cpu_s),2) cpu_seconds,
           round(max(peak_commit_bytes)/1048576.,1) peak_commit_MiB,max(t_request) last_request
           from (select * from runs order by rowid desc limit 500)
           group by provider,session order by last_request desc limit 20"""))
    add("wiztree",lambda: json.loads((home/"wiztree-cache.json").read_text(encoding="utf8"))["current"])
    if home.name=="main":
        if (home/"capacity.json").is_file():
            def capacity():
                data = json.loads((home/"capacity.json").read_text(encoding="utf8"))
                return {k:data.get(k) for k in ("as_of","free_bytes","level","defer_optional_builds",
                                                "reclaim_target_bytes","scan","previous_capture")}
            add("capacity", capacity)
        for drive in ("C:","D:"):
            add(drive, lambda: round(shutil.disk_usage(drive+"/").free/2**30,2))
        add("compat_history",lambda: read(legacy/"session-ledger.sqlite3",
            """select repo,agent,registered_at,status,exit_code from executions
               order by registered_at desc limit 12"""))
        add("last_legacy_changes",lambda: read(legacy/"change-history.sqlite3",
            "select ts,kind from events order by id desc limit 10"))
        if (home/"inventory/changes.sqlite3").is_file():
            add("inventory",lambda: read(home/"inventory/changes.sqlite3",
                "select ts,kind,payload from events where kind='file_changes' order by id desc limit 8"))
    return result
