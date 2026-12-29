"""Read-only view of the agent apps that are already running (coverage = observed).

Measured 2026-10-13 (audits/20261013-session-control, E8a): Claude desktop and the Codex app (ChatGPT.exe)
each keep almost their whole process tree in one job they hold themselves; Cursor has no app-level job,
only per-renderer sandbox jobs. A running app cannot be moved under the Guardian's job, so this module
only measures them. Job handles are duplicated with JOB_OBJECT_QUERY and closed right after each read,
because some of these jobs are kill-on-close and a handle we kept open would delay that cleanup.
"""
import ctypes
import ctypes.wintypes as w
import os
import time

from . import providers as PV
from . import winjob as wj

APP_ROOTS = {"claude.exe": "Claude", "chatgpt.exe": "Codex", "cursor.exe": "Cursor", "grok.exe": "Grok",
             "gemini.exe": "Gemini", "antigravity.exe": "Antigravity"}
IO_DETAIL_IMAGES = 8  # images with the most I/O bytes a LoadObserver sample splits into read and write

_ntdll = ctypes.WinDLL("ntdll")
_ntdll.NtQuerySystemInformation.restype = ctypes.c_long
_ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                            ctypes.POINTER(ctypes.c_ulong)]
DuplicateHandle = wj._bind("DuplicateHandle", w.BOOL, wj.HANDLE, wj.HANDLE, wj.HANDLE,
                           ctypes.POINTER(wj.HANDLE), w.DWORD, w.BOOL, w.DWORD)
GetProcessTimes = wj._bind("GetProcessTimes", w.BOOL, wj.HANDLE, ctypes.POINTER(w.FILETIME),
                           ctypes.POINTER(w.FILETIME), ctypes.POINTER(w.FILETIME), ctypes.POINTER(w.FILETIME))


class _HandleEntry(ctypes.Structure):
    _fields_ = [("Object", ctypes.c_void_p), ("Pid", ctypes.c_size_t), ("Value", ctypes.c_size_t),
                ("Access", w.ULONG), ("Backtrace", w.USHORT), ("TypeIndex", w.USHORT), ("Attrs", w.ULONG),
                ("Reserved", w.ULONG)]


def _handles():
    size = 1 << 22
    while True:
        buf = ctypes.create_string_buffer(size)
        need = ctypes.c_ulong()
        st = _ntdll.NtQuerySystemInformation(64, buf, size, ctypes.byref(need)) & 0xFFFFFFFF
        if st == 0:
            break
        if st != 0xC0000004 or size > 1 << 30:
            raise OSError(f"NtQuerySystemInformation status {st:#x}")
        size = max(size * 2, need.value + (1 << 20))
    n = ctypes.c_size_t.from_buffer(buf).value
    return [(e.Pid, e.Value, e.TypeIndex) for e in (_HandleEntry * n).from_buffer(buf, 16)]


def _job_type_index():
    probe = wj.Job.create()
    try:
        for pid, val, t in _handles():
            if pid == os.getpid() and val == probe.h:
                return t
    finally:
        probe.close()
    return None


def _dup(owner_pid, value):
    src = wj.OpenProcess(wj.PROCESS_DUP_HANDLE, False, owner_pid)
    if not src:
        return None
    try:
        out = wj.HANDLE()
        ok = DuplicateHandle(src, wj.HANDLE(value), wj.GetCurrentProcess(), ctypes.byref(out), wj.JOB_OBJECT_QUERY,
                             False, 0)
        return out.value if ok else None
    finally:
        wj.CloseHandle(src)


def _process_cpu_s(pid):
    h = wj.OpenProcess(wj.PROCESS_QUERY_LIMITED, False, pid)
    if not h:
        return 0.0
    try:
        c, e, k, u = w.FILETIME(), w.FILETIME(), w.FILETIME(), w.FILETIME()
        if not GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
            return 0.0
        ft = lambda f: (f.dwHighDateTime << 32) | f.dwLowDateTime
        return (ft(k) + ft(u)) / 1e7
    finally:
        wj.CloseHandle(h)


def _process_times():
    """{pid: (image name, kernel+user CPU seconds, read+write transfer bytes, write transfer bytes)} for every process
    from one SystemProcessInformation call, so elevated and protected processes (Defender, services) are counted too.
    x64 SYSTEM_PROCESS_INFORMATION offsets; measured 2026-10-17: 612 processes in about 7 ms, CPU seconds equal to
    GetProcessTimes on all 422 readable. ReadTransferCount and WriteTransferCount at 0xE8 and 0xF0 (the overnight
    monitor's offsets, checked 2026-11-17 against GetProcessIoCounters) count logical I/O, cache hits included."""
    size = 1 << 22
    while True:
        buf = ctypes.create_string_buffer(size)
        need = ctypes.c_ulong()
        st = _ntdll.NtQuerySystemInformation(5, buf, size, ctypes.byref(need)) & 0xFFFFFFFF
        if st == 0:
            break
        if st != 0xC0000004 or size > 1 << 28:
            raise OSError(f"NtQuerySystemInformation status {st:#x}")
        size = max(size * 2, need.value + (1 << 20))
    out, off = {}, 0
    while True:
        at = lambda t, o: t.from_buffer(buf, off + o).value
        cpu = at(ctypes.c_longlong, 0x28) + at(ctypes.c_longlong, 0x30)  # UserTime + KernelTime, 100 ns
        name_len, name_ptr = at(ctypes.c_ushort, 0x38), at(ctypes.c_void_p, 0x40)  # ImageName
        wr = at(ctypes.c_ulonglong, 0xF0)  # WriteTransferCount
        io = at(ctypes.c_ulonglong, 0xE8) + wr  # ReadTransferCount + WriteTransferCount
        out[at(ctypes.c_size_t, 0x50)] = (ctypes.wstring_at(name_ptr, name_len // 2) if name_ptr else "", cpu / 1e7, io,
                                          wr)
        nxt = ctypes.c_ulong.from_buffer(buf, off).value
        if not nxt:
            return out
        off += nxt


class AppObserver:
    """Finds each app's root process and its widest self-held job, then reports CPU cores and coverage."""

    def __init__(self, refresh_s=30.0):
        self.refresh_s = refresh_s
        self._jt = None
        self._found = {}      # root pid -> dict(name, exe, holder, value, members, tree)
        self._last_scan = 0.0
        self._prev = {}       # root pid -> (t, cpu_s)

    def _scan(self):
        table = wj.process_table()
        candidates = [p for p, (pp, exe) in table.items() if exe.lower() in APP_ROOTS
                      and not (pp in table and table[pp][1].lower() == exe.lower())]
        roots = []
        for p in candidates:
            exe = table[p][1]
            low = exe.lower()
            if low in ("claude.exe", "grok.exe"):
                path = wj.image_path(p)
                if path is not None and not PV.protected_app(exe, path):
                    continue
            roots.append(p)
        if self._jt is None:
            self._jt = _job_type_index()
        trees = {r: wj.descendants(r, table) for r in roots}
        owner = {p: r for r, ps in trees.items() for p in ps}
        best = {}
        for pid, val, t in _handles():
            r = owner.get(pid)
            if t != self._jt or r is None or pid == os.getpid():
                continue
            h = _dup(pid, val)
            if not h:
                continue
            try:
                if not wj.in_job(r, h):
                    continue
                j = wj.Job(h, "app")
                n = len(j.pids())
                if n > best.get(r, {}).get("members", 0):
                    best[r] = {"holder": pid, "value": val, "members": n}
            except OSError:
                pass
            finally:
                wj.CloseHandle(h)
        found = {}
        for r in roots:
            exe = table[r][1]
            birth = None
            hw = wj.open_waitable(r)
            if hw:
                try:
                    birth = wj._process_birth(hw)
                except OSError:
                    birth = None
                finally:
                    wj.CloseHandle(hw)
            info = {"name": APP_ROOTS[exe.lower()], "exe": exe, "tree": trees[r], "birth": birth}
            b = best.get(r, {})
            if b.get("members", 0) * 2 >= len(trees[r]):  # a 1-process sandbox job is not an app-level job
                info.update(b)
            found[r] = info
        self._prev = {
            k: v for k, v in self._prev.items()
            if k in found and (found[k].get("birth") is None or len(v) < 3 or v[2] == found[k].get("birth"))
        }
        self._found = found  # one assignment: members() reads it from the census thread
        self._last_scan = time.time()

    def members(self, table):
        """{"app/<name>-<root pid>": member pids} for the process census, for each app the last scan found: its app
        job's own list where the scan found one, else the root's tree in this table, which the census has just read
        (the scan's tree is up to refresh_s old). An app whose root pid now names another image has exited."""
        kids = {}
        for pid, (ppid, _) in table.items():
            if pid != ppid:
                kids.setdefault(ppid, []).append(pid)
        out = {}
        for r, info in list(self._found.items()):
            if table.get(r, (0, ""))[1].lower() != info["exe"].lower():
                continue
            key = f"app/{info['name']}-{r}"
            if "holder" in info:
                h = _dup(info["holder"], info["value"])
                if h:
                    try:
                        out[key] = wj.Job(h, "app").pids()
                        continue
                    except OSError:
                        pass
                    finally:
                        wj.CloseHandle(h)
            # a set, not wj.descendants, whose list check took 57 ms for a 6,000 process tree against 1.4 ms here
            # (measured 2026-10-23)
            seen, stack = {r}, [r]
            while stack:
                for c in kids.get(stack.pop(), ()):
                    if c not in seen:
                        seen.add(c)
                        stack.append(c)
            out[key] = seen
        return out

    def sample(self):
        if time.time() - self._last_scan > self.refresh_s or not self._found:
            try:
                self._scan()
            except OSError as e:
                return [{"name": "?", "error": str(e)}]
        out, now = [], time.perf_counter()
        for r, info in list(self._found.items()):
            row = {"name": info["name"], "root_pid": r, "procs": len(info["tree"]),
                   "hosts_guardian": os.getpid() in info["tree"]}
            cpu_s = None
            if "holder" in info:
                h = _dup(info["holder"], info["value"])
                if h:
                    try:
                        j = wj.Job(h, "app")
                        cpu_s = j.accounting()["cpu_s"]
                        row["job_members"] = info["members"]
                        row["coverage"] = f"observed: app job, {info['members']} of {len(info['tree'])} processes"
                    except OSError:
                        cpu_s = None
                    finally:
                        wj.CloseHandle(h)
            if cpu_s is None:
                # no app-level job (Cursor) or it went away: sum the process tree; exited children drop out
                cpu_s = sum(_process_cpu_s(p) for p in info["tree"])
                row["coverage"] = f"observed: process tree sum, {len(info['tree'])} processes"
            birth = info.get("birth")
            prev = self._prev.get(r)
            if prev and len(prev) >= 3 and birth is not None and prev[2] is not None and prev[2] != birth:
                prev = None
            self._prev[r] = (now, cpu_s, birth)
            row["cores"] = round(max(0.0, (cpu_s - prev[1]) / (now - prev[0])), 2) if prev and now > prev[0] else None
            out.append(row)
        return out


class LoadObserver:
    """CPU of every process outside Guardian's jobs, grouped by image name, so the dashboard shows what else is
    loading the machine (a browser, Raycast, Defender) next to what the agents use, and their I/O bytes for the disk
    rule."""

    supports_short_poll = True

    def __init__(self, times=None, busy=None, cpus=None):
        self._times = times or _process_times
        self._busy = busy or wj.system_busy()  # whole-machine busy fraction since the previous call
        self._cpus = cpus or os.cpu_count()
        self._prev = None  # (t, {pid: (name, cpu_s)})
        self._acc_start = None
        self._acc_last = None
        self._acc_prev = None
        self._acc_groups = {}   # lower image -> [display_name, cpu_s_sum, seen_pids_set]
        self._acc_in_jobs = 0.0
        self._acc_io = {}       # display_name -> total bytes
        self._acc_rw = {}       # lower image -> [read_bytes, write_bytes]
        self._acc_split = False
        self._acc_has_io = False
        self._acc_ticks = 0

    def _build_io_out(self, groups, io, rw, has_io, split, top, count_of):
        if not has_io:
            return None
        io_out = {"bytes": sum(io.values()), "top": dict(sorted(io.items(), key=lambda kv: -kv[1])[:top])}
        if split:
            # for the ledger only: {image: [read, write, processes]} of the busiest images, and System (pid 4)
            # whenever it was sampled, idle or not among them
            busiest = sorted(((groups[k][0], r, wr, count_of(groups[k])) for k, (r, wr) in rw.items() if r + wr > 0),
                             key=lambda x: (-(x[1] + x[2]), x[0]))[:IO_DETAIL_IMAGES]
            io_out["detail"] = {n: [r, wr, k] for n, r, wr, k in busiest}
            if "system" in rw:
                io_out["system"] = rw["system"]
        return io_out

    def poll_short(self, members, now=None):
        """Accumulate one short sub-tick (e.g. 250 ms) into the pending flush window.

        Catches short-lived processes that appear and vanish between 2.0 s flush ticks, plus bounded
        birth-first-seen accounting for genuinely newly spawned PIDs (cpu_s <= dt * cpus) without
        double-counting long-lived PIDs. Returns {lower_image: step_cores} for outside processes,
        or None on the initial baseline priming call.
        """
        now = time.monotonic() if now is None else now
        if self._acc_prev is None:
            cur = self._times()
            self._busy()  # prime whole-machine busy baseline for the first flush()
            self._acc_prev = cur
            self._acc_start = now
            self._acc_last = now
            self._acc_ticks = 0
            return None
        if now <= self._acc_last:
            return {}
        cur = self._times()
        prev = self._acc_prev
        dt = now - self._acc_last
        self._acc_prev = cur
        self._acc_last = now
        self._acc_ticks += 1
        cpus = self._cpus or 1
        max_birth_cpu = dt * cpus
        step_split = any(len(v) > 3 for v in cur.values()) and any(len(v) > 3 for v in prev.values())
        if any(len(v) > 2 for v in cur.values()):
            self._acc_has_io = True
        if step_split:
            self._acc_split = True
        step_cores = {}
        for pid, (name, cpu_s, *rest) in cur.items():
            if pid == 0:
                continue
            old = prev.get(pid)
            if old and old[0] == name:
                d_cpu = max(0.0, cpu_s - old[1])
                d_io = (rest[0] - old[2]) if (rest and len(old) > 2 and rest[0] > old[2]) else 0
                if step_split and len(rest) > 1 and len(old) > 3:
                    d_wr = max(0, rest[1] - old[3])
                    d_rd = max(0, rest[0] - old[2] - d_wr)
                else:
                    d_rd = d_wr = 0
            elif 0.0 <= cpu_s <= max_birth_cpu:
                # Safe birth-first-seen: a PID absent from the prior snapshot that could physically have started in dt
                d_cpu = cpu_s
                d_io = rest[0] if (rest and rest[0] > 0) else 0
                if step_split and len(rest) > 1:
                    d_wr = max(0, rest[1])
                    d_rd = max(0, rest[0] - d_wr)
                else:
                    d_rd = d_wr = 0
            else:
                continue
            if pid in members:
                self._acc_in_jobs += d_cpu
                continue
            key = name.lower()
            g = self._acc_groups.get(key)
            if g is None:
                g = [name, 0.0, set()]
                self._acc_groups[key] = g
            g[1] += d_cpu
            g[2].add(pid)
            step_cores[key] = step_cores.get(key, 0.0) + d_cpu / dt
            if d_io > 0:
                self._acc_io[g[0]] = self._acc_io.get(g[0], 0) + d_io
            if step_split and len(rest) > 1:
                x = self._acc_rw.get(key)
                if x is None:
                    x = [0, 0]
                    self._acc_rw[key] = x
                x[0] += d_rd
                x[1] += d_wr
        return step_cores

    def flush(self, members, now=None, top=5):
        """Emit the accumulated short-tick window using the same shape as sample(), plus short_ticks."""
        now = time.monotonic() if now is None else now
        if self._acc_prev is None or now > self._acc_last:
            self.poll_short(members, now=now)
        total_dt = (self._acc_last - self._acc_start) if (self._acc_start is not None and self._acc_last is not None) else 0.0
        ticks = self._acc_ticks
        if ticks == 0 or total_dt <= 0:
            return None
        busy = self._busy()
        groups = self._acc_groups
        in_jobs_s = self._acc_in_jobs
        io = self._acc_io
        rw = self._acc_rw
        has_io = self._acc_has_io
        split = self._acc_split
        # Reset accumulator while preserving _acc_prev for a contiguous next window
        self._acc_start = self._acc_last
        self._acc_groups = {}
        self._acc_in_jobs = 0.0
        self._acc_io = {}
        self._acc_rw = {}
        self._acc_split = False
        self._acc_has_io = False
        self._acc_ticks = 0
        rows = sorted(((g[0], g[1] / total_dt, len(g[2])) for g in groups.values()), key=lambda r: -r[1])
        outside = sum(r[1] for r in rows)
        in_jobs = in_jobs_s / total_dt
        machine = None if busy is None else busy * self._cpus
        io_out = self._build_io_out(groups, io, rw, has_io, split, top, lambda g: len(g[2]))
        return {"cores": round(outside, 2), "processes": sum(r[2] for r in rows),
                "top": [{"name": n, "cores": round(c, 2), "processes": k} for n, c, k in rows[:top] if c >= 0.01],
                "machine_cores": None if machine is None else round(machine, 2),
                "unattributed_cores": None if machine is None else round(max(0.0, machine - outside - in_jobs), 2),
                "coverage": f"observed: every process outside Guardian's jobs, protected ones too; "
                            f"accumulated across {ticks} short ticks with bounded birth-first-seen",
                "io": io_out,
                "short_ticks": ticks}

    def sample(self, members, now=None, top=5):
        now = time.monotonic() if now is None else now
        cur, busy = self._times(), self._busy()
        prev, self._prev = self._prev, (now, cur)
        if not prev or now <= prev[0]:
            return None
        groups, in_jobs, io = {}, 0.0, {}
        # read and write bytes apart only when both tables carry the write count (_process_times' 4th element)
        split = any(len(v) > 3 for v in cur.values()) and any(len(v) > 3 for v in prev[1].values())
        rw = {}  # lower-case image name -> [read, write] bytes since the last sample
        for pid, (name, cpu_s, *rest) in cur.items():
            old = prev[1].get(pid)
            # pid 0 is the idle process; a pid seen for the first time, or reused by another image, waits a sample
            if pid == 0 or not old or old[0] != name:
                continue
            cores = max(0.0, cpu_s - old[1]) / (now - prev[0])
            if pid in members:
                in_jobs += cores
                continue
            g = groups.setdefault(name.lower(), [name, 0.0, 0])
            g[1] += cores
            g[2] += 1
            if rest and len(old) > 2 and rest[0] > old[2]:
                io[g[0]] = io.get(g[0], 0) + rest[0] - old[2]
            if split and len(rest) > 1 and len(old) > 3:
                # a counter that went back (a pid reused by the same image) counts 0
                wr = max(0, rest[1] - old[3])
                x = rw.setdefault(name.lower(), [0, 0])
                x[0] += max(0, rest[0] - old[2] - wr)
                x[1] += wr
        rows = sorted(groups.values(), key=lambda g: -g[1])
        outside = sum(g[1] for g in rows)
        machine = None if busy is None else busy * self._cpus
        io_out = None
        if any(len(v) > 2 for v in cur.values()):
            io_out = {"bytes": sum(io.values()), "top": dict(sorted(io.items(), key=lambda kv: -kv[1])[:top])}
            if split:
                # for the ledger only: {image: [read, write, processes]} of the busiest images, and System (pid 4)
                # whenever it was sampled, idle or not among them
                busiest = sorted(((groups[k][0], r, wr, groups[k][2]) for k, (r, wr) in rw.items() if r + wr > 0),
                                 key=lambda x: (-(x[1] + x[2]), x[0]))[:IO_DETAIL_IMAGES]
                io_out["detail"] = {n: [r, wr, k] for n, r, wr, k in busiest}
                if "system" in rw:
                    io_out["system"] = rw["system"]
        return {"cores": round(outside, 2), "processes": sum(g[2] for g in rows),
                "top": [{"name": n, "cores": round(c, 2), "processes": k} for n, c, k in rows[:top] if c >= 0.01],
                "machine_cores": None if machine is None else round(machine, 2),
                # interrupts and DPCs, and processes that started and ended between two samples, belong to no row
                "unattributed_cores": None if machine is None else round(max(0.0, machine - outside - in_jobs), 2),
                "coverage": "observed: every process outside Guardian's jobs, protected ones too; "
                            "a new process counts from its second sample",
                # read+write bytes since the last sample, for the disk rule's share (P.io_share); the daemon takes
                # this out before the reading goes into a ledger row
                "io": io_out}
