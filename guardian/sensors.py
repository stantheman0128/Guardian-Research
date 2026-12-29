"""Machine readings the daemon adds to its ledger rows: the foreground app and the disks every second, the GPU every 5
seconds, and the process census of the desktop jobs and the apps every 10 seconds.

Only image basenames are recorded, never a window title, a command line, the environment or a full path. A reader
that fails returns None, so the row gets a null and the loop that called it goes on. Nothing here starts a process.
"""
import collections
import ctypes
import ctypes.wintypes as w
import math
import os
import time

from . import winjob as wj

_user32 = ctypes.WinDLL("user32", use_last_error=True)
GetForegroundWindow = _user32.GetForegroundWindow
GetForegroundWindow.restype, GetForegroundWindow.argtypes = w.HWND, []
GetWindowThreadProcessId = _user32.GetWindowThreadProcessId
GetWindowThreadProcessId.restype = w.DWORD
GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", w.UINT), ("dwTime", w.DWORD)]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_GetLastInputInfo = _user32.GetLastInputInfo
_GetLastInputInfo.restype, _GetLastInputInfo.argtypes = w.BOOL, [ctypes.POINTER(_LASTINPUTINFO)]
_GetTickCount64 = _kernel32.GetTickCount64
_GetTickCount64.restype, _GetTickCount64.argtypes = ctypes.c_uint64, []


def last_input_age_s():
    """Seconds since the last keyboard or mouse input event in this desktop session, or None on error."""
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not _GetLastInputInfo(ctypes.byref(lii)):
            return None
        now32 = int(_GetTickCount64()) & 0xFFFFFFFF
        delta_ms = (now32 - int(lii.dwTime)) & 0xFFFFFFFF
        return round(delta_ms / 1000.0, 3)
    except Exception:
        return None


def foreground():
    """{"exe": image basename, "pid": pid} of the process that owns the foreground window, or None when there is no
    foreground window or its process cannot be read. Neither call sends a message, so a hung window cannot stall it.
    Measured 2026-10-20: a copy started the way the daemon leaves its job (conhost --headless through WMI
    Win32_Process.Create) runs on WinSta0\\Default in Stan's session and reads the foreground window."""
    try:
        hwnd = GetForegroundWindow()
        if not hwnd:
            return None
        pid = w.DWORD()
        GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        path = wj.image_path(pid.value) if pid.value else None
        return {"exe": os.path.basename(path), "pid": pid.value} if path else None
    except Exception:  # a reading, never a reason to stop the loop
        return None


# ---- process census -------------------------------------------------------------------------------------------------
def census(pids, table, top=5):
    """How many processes one desktop job or app holds and what they are: {"n": processes, "top": [[image basename,
    count], ...] most first, "parent": [pid, basename, direct children] for the process that started the most of
    them, or None}. pids are the members (a job's list, or an app's tree); table is one wj.process_table() read for
    the whole census. A member that left the table between the two reads counts as "?", and a parent is named by
    the process that holds its pid when the table was read. One pass over the members: 6,000 take a few ms."""
    pids = set(pids)
    names, parents = collections.Counter(), collections.Counter()
    for p in pids:
        ppid, exe = table.get(p, (None, "?"))
        names[exe.rsplit("\\", 1)[-1]] += 1
        if ppid is not None:
            parents[ppid] += 1
    parent = None
    if parents:
        ppid, k = max(parents.items(), key=lambda kv: (kv[1], -kv[0]))  # a tie goes to the lower pid
        parent = [ppid, table[ppid][1].rsplit("\\", 1)[-1] if ppid in table else None, k]
    return {"n": len(pids), "top": [[x, k] for x, k in sorted(names.items(), key=lambda kv: (-kv[1], kv[0]))[:top]],
            "parent": parent}


# ---- GPU ------------------------------------------------------------------------------------------------------------
NVML = r"C:\Windows\System32\nvml.dll"
GPU_3D = r"\GPU Engine(*engtype_3D)\Utilization Percentage"
GPU_DEDICATED = r"\GPU Adapter Memory(*)\Dedicated Usage"
PDH_FMT_DOUBLE, PDH_FMT_NOCAP100, PDH_MORE_DATA = 0x200, 0x8000, 0x800007D2
PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA = 0, 1
MiB = 2**20


class _Utilization(ctypes.Structure):
    _fields_ = [("gpu", ctypes.c_uint), ("memory", ctypes.c_uint)]


class _Memory(ctypes.Structure):
    _fields_ = [("total", ctypes.c_ulonglong), ("free", ctypes.c_ulonglong), ("used", ctypes.c_ulonglong)]


class _MemoryV2(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint), ("total", ctypes.c_ulonglong), ("reserved", ctypes.c_ulonglong),
                ("free", ctypes.c_ulonglong), ("used", ctypes.c_ulonglong)]


class _FmtValue(ctypes.Structure):  # PDH_FMT_COUNTERVALUE read as a double
    _fields_ = [("CStatus", w.DWORD), ("doubleValue", ctypes.c_double)]


class _FmtItem(ctypes.Structure):  # PDH_FMT_COUNTERVALUE_ITEM_W
    _fields_ = [("szName", w.LPWSTR), ("FmtValue", _FmtValue)]


class GpuReader:
    """Utilization and VRAM of the first NVIDIA GPU through NVML, which the Sentinel collector read through
    nvidia-smi on this machine. When NVML fails: the 3D engines' utilization summed and capped at 100 and the
    adapters' dedicated memory from performance counters, the collector's fallback. read() gives
    {"util_pct", "vram_used_mb", "vram_total_mb", "source"} with source "nvml" or "counters", or None."""

    def __init__(self, nvml_path=NVML, retry_s=60.0):
        self.nvml_path, self.retry_s = nvml_path, retry_s
        self.error = None         # why the last reading did not come from NVML, or failed
        self._nvml = None         # (dll, device handle) once NVML is up
        self._nvml_failed = None  # monotonic time NVML last failed; it is tried again after retry_s
        self._nvml_error = None
        self._pdh = None          # (pdh dll, query, utilization counter, memory counter)

    def read(self):
        try:
            got = self._read_nvml()
            self.error = None
            return got
        except Exception as e:
            nvml = f"nvml: {e}"
        try:
            got = self._read_counters()
            self.error = nvml
            return got
        except Exception as e:
            self.error = f"{nvml}; counters: {e}"
            return None

    def close(self):
        if self._nvml:
            self._nvml[0].nvmlShutdown()
            self._nvml = None
        if self._pdh:
            self._pdh[0].PdhCloseQuery(self._pdh[1])
            self._pdh = None

    # NVML. Memory as nvidia-smi shows it: nvmlDeviceGetMemoryInfo_v2 leaves out the driver's reserved memory, as
    # nvidia-smi does (measured 2026-10-20: 2866 MiB used, nvidia-smi 2872 a moment later, 115 MiB reserved), while
    # the first version counts it as used. The first version is the fallback for a driver without _v2.
    def _read_nvml(self):
        if self._nvml is None:
            if self._nvml_failed is not None and time.monotonic() - self._nvml_failed < self.retry_s:
                raise OSError(self._nvml_error)
            try:
                self._nvml = self._open_nvml()
            except Exception as e:
                self._nvml_failed, self._nvml_error = time.monotonic(), str(e)
                raise
        dll, dev = self._nvml
        try:
            u = _Utilization()
            self._check(dll, "nvmlDeviceGetUtilizationRates", dll.nvmlDeviceGetUtilizationRates(dev, ctypes.byref(u)))
            m = _MemoryV2(version=ctypes.sizeof(_MemoryV2) | (2 << 24))
            if getattr(dll, "nvmlDeviceGetMemoryInfo_v2", None) is None or \
                    dll.nvmlDeviceGetMemoryInfo_v2(dev, ctypes.byref(m)):
                m = _Memory()
                self._check(dll, "nvmlDeviceGetMemoryInfo", dll.nvmlDeviceGetMemoryInfo(dev, ctypes.byref(m)))
        except Exception as e:
            self._nvml = None  # opened again after retry_s, the GPU or the driver may have gone away
            self._nvml_failed, self._nvml_error = time.monotonic(), str(e)
            dll.nvmlShutdown()
            raise
        return {"util_pct": u.gpu, "vram_used_mb": round(m.used / MiB), "vram_total_mb": round(m.total / MiB),
                "source": "nvml"}

    def _open_nvml(self):
        dll = ctypes.CDLL(self.nvml_path)
        dll.nvmlErrorString.restype = ctypes.c_char_p
        self._check(dll, "nvmlInit_v2", dll.nvmlInit_v2())
        try:
            n, dev = ctypes.c_uint(), ctypes.c_void_p()
            self._check(dll, "nvmlDeviceGetCount_v2", dll.nvmlDeviceGetCount_v2(ctypes.byref(n)))
            if not n.value:
                raise OSError("NVML sees no GPU")
            self._check(dll, "nvmlDeviceGetHandleByIndex_v2", dll.nvmlDeviceGetHandleByIndex_v2(0, ctypes.byref(dev)))
        except Exception:
            dll.nvmlShutdown()
            raise
        return dll, dev

    @staticmethod
    def _check(dll, name, code):
        if code:
            raise OSError(f"{name} returned {code} ({dll.nvmlErrorString(code).decode(errors='replace')})")

    # performance counters, opened on the first NVML failure and kept: utilization is a rate, so each reading is the
    # average since the one before, and the first after opening has none
    def _read_counters(self):
        if self._pdh is None:
            self._pdh = self._open_counters()
        pdh, query, util_c, mem_c = self._pdh
        st = pdh.PdhCollectQueryData(query)
        if st:
            raise OSError(f"PdhCollectQueryData returned {st:#x}")
        util = self._sum(pdh, util_c, PDH_FMT_DOUBLE)
        used = self._sum(pdh, mem_c, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100)
        if util is None and used is None:
            raise OSError("no GPU counter has a value")
        return {"util_pct": None if util is None else round(min(util, 100.0), 1),
                "vram_used_mb": None if used is None else round(used / MiB), "vram_total_mb": None,
                "source": "counters"}

    @staticmethod
    def _open_counters():
        pdh = ctypes.WinDLL("pdh")
        pdh.PdhOpenQueryW.restype = pdh.PdhAddEnglishCounterW.restype = w.DWORD
        pdh.PdhCollectQueryData.restype = pdh.PdhGetFormattedCounterArrayW.restype = w.DWORD
        pdh.PdhOpenQueryW.argtypes = [w.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
        pdh.PdhAddEnglishCounterW.argtypes = [ctypes.c_void_p, w.LPCWSTR, ctypes.c_size_t,
                                              ctypes.POINTER(ctypes.c_void_p)]
        pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
        pdh.PdhGetFormattedCounterArrayW.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD),
                                                     ctypes.POINTER(w.DWORD), ctypes.c_void_p]
        pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
        query, util_c, mem_c = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        st = pdh.PdhOpenQueryW(None, 0, ctypes.byref(query))
        if st:
            raise OSError(f"PdhOpenQueryW returned {st:#x}")
        for path, c in ((GPU_3D, util_c), (GPU_DEDICATED, mem_c)):
            st = pdh.PdhAddEnglishCounterW(query, path, 0, ctypes.byref(c))
            if st:
                pdh.PdhCloseQuery(query)
                raise OSError(f"PdhAddEnglishCounterW {path} returned {st:#x}")
        return pdh, query, util_c, mem_c

    @staticmethod
    def _sum(pdh, counter, fmt):
        """Sum of the instances with valid data, or None when there is none (no instance, or the first reading)."""
        size, n = w.DWORD(0), w.DWORD(0)
        if pdh.PdhGetFormattedCounterArrayW(counter, fmt, ctypes.byref(size), ctypes.byref(n), None) != PDH_MORE_DATA:
            return None
        buf = (ctypes.c_byte * size.value)()
        if pdh.PdhGetFormattedCounterArrayW(counter, fmt, ctypes.byref(size), ctypes.byref(n), buf):
            return None
        items = ctypes.cast(buf, ctypes.POINTER(_FmtItem))
        vals = [items[i].FmtValue.doubleValue for i in range(n.value)
                if items[i].FmtValue.CStatus in (PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA)]
        return sum(vals) if vals else None


# ---- disks ----------------------------------------------------------------------------------------------------------
# One PDH query over every physical disk, read once a tick. Measured 2026-11-17 (disk_v4 design_pdh_cost.py, these
# counters and Modified Page List Bytes): opening the query and the first collect took 581 ms, so it opens off the 1 Hz
# loop; after that a reading took 0.24 ms in the median and 0.69 ms at most. A rate counter averages over the time
# since the collect before, so the query is collected once a tick and its window is that tick.
DISK_COUNTERS = {"idle": "% Idle Time", "read_s": "Avg. Disk sec/Read", "write_s": "Avg. Disk sec/Write",
                 "queue": "Current Disk Queue Length", "reads_s": "Disk Reads/sec", "writes_s": "Disk Writes/sec",
                 "read_bps": "Disk Read Bytes/sec", "write_bps": "Disk Write Bytes/sec"}
MODIFIED_LIST = r"\Memory\Modified Page List Bytes"
MIN_DISK_WINDOW_S = 0.2


class DiskReader:
    """Each physical disk's busy %, read and write latency, current queue, reads and writes a second and throughput,
    and the modified page list (cached writes the lazy writer has yet to flush). Not PhysicalDisk(_Total): on 11-17 a
    second, idle disk halved its busy %. open() takes about half a second; read() gives {"disks": {instance name:
    {"busy", "read_ms", "write_ms", "queue", "reads_s", "writes_s", "read_mib_s", "write_mib_s", "seconds"}},
    "modified_gib"}, or None when the collect fails or comes within MIN_DISK_WINDOW_S of the one before (error says
    why)."""

    def __init__(self):
        self.error = None
        self._pdh = None   # (pdh dll, query, {key: counter}, modified-list counter)
        self._t = None     # monotonic time of the last collect

    def open(self):
        pdh = ctypes.WinDLL("pdh")
        pdh.PdhOpenQueryW.restype = pdh.PdhAddEnglishCounterW.restype = w.DWORD
        pdh.PdhCollectQueryData.restype = pdh.PdhGetFormattedCounterArrayW.restype = w.DWORD
        pdh.PdhOpenQueryW.argtypes = [w.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
        pdh.PdhAddEnglishCounterW.argtypes = [ctypes.c_void_p, w.LPCWSTR, ctypes.c_size_t,
                                              ctypes.POINTER(ctypes.c_void_p)]
        pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
        pdh.PdhGetFormattedCounterArrayW.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD),
                                                     ctypes.POINTER(w.DWORD), ctypes.c_void_p]
        pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
        query = ctypes.c_void_p()
        st = pdh.PdhOpenQueryW(None, 0, ctypes.byref(query))
        if st:
            raise OSError(f"PdhOpenQueryW returned {st:#x}")
        counters, paths = {}, {k: "\\PhysicalDisk(*)\\" + v for k, v in DISK_COUNTERS.items()}
        paths["modified"] = MODIFIED_LIST
        for k, path in paths.items():
            c = ctypes.c_void_p()
            st = pdh.PdhAddEnglishCounterW(query, path, 0, ctypes.byref(c))
            if st:
                pdh.PdhCloseQuery(query)
                raise OSError(f"PdhAddEnglishCounterW {path} returned {st:#x}")
            counters[k] = c
        pdh.PdhCollectQueryData(query)  # rates need two collects; this is the first
        self._t = time.monotonic()
        self._pdh = (pdh, query, counters)
        return self

    def read(self):
        if self._pdh is None:
            self.error = "not open"
            return None
        pdh, query, counters = self._pdh
        try:
            st = pdh.PdhCollectQueryData(query)
            now = time.monotonic()
            seconds, self._t = now - self._t, now
            if st:
                raise OSError(f"PdhCollectQueryData returned {st:#x}")
            if seconds < MIN_DISK_WINDOW_S:  # two collects this close give rates of a few I/Os
                raise OSError(f"a window of {seconds * 1000:.0f} ms is too short")
            vals = {k: self._items(pdh, c, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100) for k, c in counters.items()}
        except Exception as e:
            self.error = str(e)
            return None
        disks = {}
        for name in vals["idle"]:
            if name == "_Total":
                continue
            v = {k: vals[k].get(name) for k in DISK_COUNTERS}
            if any(x is None for x in v.values()):
                continue
            disks[name] = {"busy": round(min(100.0, max(0.0, 100.0 - v["idle"])), 1),
                           "read_ms": round(1000 * v["read_s"], 2), "write_ms": round(1000 * v["write_s"], 2),
                           "queue": int(v["queue"]), "reads_s": round(v["reads_s"], 1),
                           "writes_s": round(v["writes_s"], 1), "read_mib_s": round(v["read_bps"] / MiB, 1),
                           "write_mib_s": round(v["write_bps"] / MiB, 1), "seconds": round(seconds, 2)}
        if not disks:
            self.error = "no disk counter has a value"
            return None
        self.error = None
        mod = sum(vals["modified"].values()) if vals["modified"] else None
        instances = set().union(*(vals[k] for k in DISK_COUNTERS)) - {"_Total"}
        # Validate additive counters against the independent whole-machine instance. A missing disk cannot
        # silently make a busy second disk look idle when interpreting a job's machine-wide storage counters.
        complete = instances == disks.keys() and all(
            "_Total" in vals[k] and math.isclose(vals[k]["_Total"], sum(vals[k][n] for n in disks),
                                                 rel_tol=1e-6, abs_tol=1e-6)
            for k in ("reads_s", "writes_s", "read_bps", "write_bps", "queue"))
        return {"disks": disks, "modified_gib": None if mod is None else round(mod / 2**30, 2),
                "disk_counters_complete": complete, "collected_monotonic": now}

    def close(self):
        if self._pdh:
            self._pdh[0].PdhCloseQuery(self._pdh[1])
            self._pdh = None

    @staticmethod
    def _items(pdh, counter, fmt):
        """{instance name: value} of the instances with valid data; {} when none has any (the first reading)."""
        size, n = w.DWORD(0), w.DWORD(0)
        if pdh.PdhGetFormattedCounterArrayW(counter, fmt, ctypes.byref(size), ctypes.byref(n), None) != PDH_MORE_DATA:
            return {}
        buf = (ctypes.c_byte * size.value)()
        if pdh.PdhGetFormattedCounterArrayW(counter, fmt, ctypes.byref(size), ctypes.byref(n), buf):
            return {}
        items = ctypes.cast(buf, ctypes.POINTER(_FmtItem))
        return {items[i].szName or "": items[i].FmtValue.doubleValue for i in range(n.value)
                if items[i].FmtValue.CStatus in (PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA)}
