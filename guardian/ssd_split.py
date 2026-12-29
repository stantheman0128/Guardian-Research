"""Guardian disk-watch companion. Physical telemetry is separate from process I/O."""
import collections
import datetime as dt
import hashlib
import json
import math
from pathlib import Path
import queue
import sqlite3
import subprocess
import threading
import time
import zlib

from guardian import incident

TRACK = {"codex.exe", "claude.exe", "grok.exe", "antigravity.exe", "cursor.exe", "omp.exe",
         "wiztree-mcp.exe", "node.exe", "python.exe", "cargo.exe", "rustc.exe", "rg.exe", "srtasks.exe"}
AGENTS = {"codex.exe", "claude.exe", "grok.exe", "antigravity.exe", "cursor.exe", "omp.exe"}
SMART = r"C:\Program Files\smartmontools\bin\smartctl.exe"
GIB = 2**30


def smart_ad():
    p = subprocess.run([SMART, "-a", "-j", "-d", "nvme", "/dev/pd0"], capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW, timeout=25)
    obj = json.loads(p.stdout)
    if obj.get("model_name") != "ADATA LEGEND 860":
        raise ValueError("unexpected device")
    h = obj["nvme_smart_health_information_log"]
    return (time.time(), hashlib.sha256(obj["serial_number"].encode()).hexdigest(),
            *[h[k] for k in ("data_units_read","data_units_written","temperature","percentage_used",
                            "critical_warning","media_errors")])


def proc_delta(prev, cur, elapsed):
    totals = collections.defaultdict(lambda: [0,0,0])
    if 0 < elapsed <= 15:
        for pid, p in cur.items():
            old = prev.get(pid)
            name = p.image.lower()
            if name in TRACK and old and p.born == old.born:
                for i,field in enumerate(("reads","writes","cpu")):
                    totals[name][i] += max(0, getattr(p,field)-getattr(old,field))
    active = sum(v[2] for n,v in totals.items() if n in AGENTS) >= 5e6*elapsed if totals else None
    return dict(totals), active


def logical_writers(prev, cur, elapsed):
    """Cross-volume process counters, never treated as physical disk attribution."""
    if not 0 < elapsed <= 15:
        return []
    top = []
    for pid, p in cur.items():
        old = prev.get(pid)
        if old and old.born == p.born and p.writes-old.writes >= 8*1024**2:
            top.append((p.writes-old.writes, pid, p.ppid, p.image))
    return sorted(top, reverse=True)[:5]


def quant(x):
    a = sorted(x)
    return [a[math.ceil(len(a)*q)-1] for q in (.5,.95,.99)] if a else None


def summarize(rows):
    result = {}
    for drive in ("C:", "D:"):
        n = hot = run = longest = active = ahot = gap = busy = read = write = seconds = 0
        dev_io = 0
        lat = [[],[]]
        last = None
        for t, disks, dev in (rows() if callable(rows) else rows):
            x = next((v for k,v in disks.items() if drive in k.split()), None)
            if not x or not .5 <= x["seconds"] <= 2.5:
                run = 0
                gap += 1
                continue
            if last is None or not 0 < t-last <= 2.5:
                run = 0
            last = t
            secs = x["seconds"]
            n += 1
            seconds += secs
            busy += secs*x["busy"]
            read += secs*x["read_mib_s"]
            write += secs*x["write_mib_s"]
            for i,k in enumerate(("read","write")):
                if x[k+"s_s"] > 0:
                    lat[i].append(x[k+"_ms"])
            stall = x["busy"] >= 95 and (max(x["read_ms"],x["write_ms"]) >= 10 or x["queue"] >= 4)
            run = run+secs if stall else 0
            longest = max(run,longest)
            if stall:
                hot += secs
            if dev:
                active += secs
                dev_io += secs*(x["read_mib_s"]+x["write_mib_s"])
                if stall:
                    ahot += secs
        if n:
            result[drive] = dict(samples=n, skipped=gap, observed_s=round(seconds), avg_busy_pct=round(busy/seconds,2),
               stall_s=round(hot,1), longest_stall_s=round(longest,1), dev_s=round(active),
               stall_s_per_dev_hour=round(ahot*3600/active,2) if active else None,
               GiB_per_dev_hour=round(dev_io*3600/1024/active,3) if active else None,
               read_GiB=round(read/1024,3),write_GiB=round(write/1024,3),
               read_ms_p50_95_99=quant(lat[0]),write_ms_p50_95_99=quant(lat[1]))
    return result


def smart_report(db, home, since):
    out = {}
    for drive in ("C:", "D:"):
        if drive == "C:":
            data = db.execute("select * from adata where t>=? order by t",(since,)).fetchall()
        else:
            src = sqlite3.connect((home/"samsung-telemetry.sqlite3").as_uri()+"?mode=ro",uri=True,timeout=1)
            try:
                data = src.execute("select t,'samsung',read_units,written_units,temp_c,wear_pct,critical_warning,media_errors from samples where t>=? order by t",(since,)).fetchall()
            finally:
                src.close()
        if not data:
            continue
        a,b = data[0],data[-1]
        ok = b[0]>a[0] and len({x[1] for x in data})==1 and all(y[2]>=x[2] and y[3]>=x[3] for x,y in zip(data,data[1:]))
        out[drive] = dict(start=a[0],end=b[0],samples=len(data),read_GiB=round((b[2]-a[2])*512000/GIB,3) if ok else None,
             write_GiB=round((b[3]-a[3])*512000/GIB,3) if ok else None,
             max_temp_c=max(x[4] for x in data),wear_pct=b[5],warning=b[6],media_errors=b[7])
    return out


def report(db, home, now):
    day = dt.datetime.fromtimestamp(now).replace(hour=0,minute=0,second=0,microsecond=0).timestamp()
    output = {"as_of":now,"latency":"percentiles of non-idle interval averages, not per-request",
              "activity":"agent CPU >= 0.5 core, sampled every 5 s","logical":"all devices, cache included"}
    for k,since in (("today",day),("last_7d",now-7*86400)):

        procs = collections.defaultdict(lambda:[0,0])
        collect = [True]
        def rows():
            for t,b in db.execute("select t,data from minutes where t>=? order by t",(since,)):
                series,p = json.loads(zlib.decompress(b))
                if collect[0] and series[0][0]>=since:
                    for name,v in p.items():
                        procs[name][0]+=v[0]
                        procs[name][1]+=v[1]
                yield from (r for r in series if r[0]>=since)
            collect[0] = False
        # Read each device as a stream. Collect process totals on the first pass only.
        physical = summarize(rows)
        output[k] = dict(physical=physical, logical_read_write_MiB={n:[round(y/2**20,2) for y in v] for n,v in procs.items()},
                         smart=smart_report(db,home,since))
        if len(physical)==2 and physical["D:"]["samples"]==physical["C:"]["samples"]:
            for field in ("read_GiB","write_GiB"):
                total = sum(x[field] for x in physical.values())
                output[k]["D_share_pct_"+field] = round(100*physical["D:"][field]/total,2) if total else None
    path = home/"ssd-split.json"
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(output,indent=2),encoding="utf8")
    tmp.replace(path)


class Monitor:
    def __init__(self, home, record):
        self.home, self.record = home,record
        self.q = queue.Queue(180)
        self.thread = threading.Thread(target=self.run,daemon=True)
        self.thread.start()

    def push(self, disks):
        try:
            self.q.put_nowait((time.time(),disks))
        except queue.Full:
            self.record("ssd_backlog")

    def run(self):
        while True:
            try:
                self.collect()
            except Exception as e:
                self.record("ssd_error",reason=type(e).__name__)
                time.sleep(30)

    def collect(self):
        with sqlite3.connect(self.home/"ssd-split.sqlite3",timeout=2) as db:
            db.execute("create table if not exists minutes(t real primary key,data blob)")
            db.execute("create table if not exists adata(t real primary key,identity_hash text,r integer,w integer,temp integer,wear integer,warning integer,errors integer)")
            db.commit()
            prev,active,series,totals = {},None,[],collections.defaultdict(lambda:[0,0])
            proc_at = smart_at = report_at = 0
            stressed = False
            first = True
            while True:
                t,disks = self.q.get()
                if t-smart_at >= 120:
                    smart_at = t
                    try:
                        sample = smart_ad()
                        db.execute("insert into adata values(?,?,?,?,?,?,?,?)",sample)
                        db.commit()
                    except Exception as e:
                        self.record("smart_error",reason=type(e).__name__)
                stressed |= any("C:" in k.split() and (v["write_mib_s"] >= 64 or
                                (v["busy"] >= 95 and max(v["read_ms"], v["write_ms"]) >= 10))
                                for k,v in disks.items())
                if time.time()-t<2 and t-proc_at >= 5:
                    _, cur = incident.shared_snapshot(fresh=True)
                    if stressed and prev:
                        self.record("logical_writers_all_volumes", start=proc_at, end=t,
                                    bytes_pid_ppid_image=logical_writers(prev,cur,t-proc_at))
                    stressed = False
                    delta,active = proc_delta(prev,cur,t-proc_at)
                    prev,proc_at = cur,t
                    for name,v in delta.items():
                        totals[name][0]+=v[0]
                        totals[name][1]+=v[1]
                series.append((t,disks,active if t-proc_at<8 else None))
                if len(series) >= (5 if first else 60):
                    blob = zlib.compress(json.dumps([series,totals],separators=(",",":")).encode(),1)
                    db.execute("insert into minutes values(?,?)",(t,blob))
                    db.execute("delete from minutes where t<?",(t-8*86400,))
                    db.execute("delete from adata where t<?",(t-30*86400,))
                    db.commit()
                    series,totals,first = [],collections.defaultdict(lambda:[0,0]),False
                    if t >= report_at:
                        report_at = t + (21600 if report_at else 120)
                        report(db,self.home,t)

