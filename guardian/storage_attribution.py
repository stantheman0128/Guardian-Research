"""Confirm a single job's storage load during repeated stalls on one active physical disk."""
import ctypes
import time

from . import winjob
from .policy import disk_window_level


class _StorageStats(ctypes.Structure):
    _fields_ = [("ops", ctypes.c_size_t), ("queue_time", ctypes.c_uint64),
                ("service_time", ctypes.c_uint64), ("size", ctypes.c_uint64)]


class _StorageInfo(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint32), ("read", _StorageStats), ("write", _StorageStats)]


def storage_totals(job, enable):
    """Windows SDK JOBOBJECT_IO_ATTRIBUTION_INFORMATION, also used by Microsoft's hcsshim QueryStorageStats."""
    info = _StorageInfo(flags=1)  # JOBOBJECT_IO_ATTRIBUTION_CONTROL_ENABLE
    if enable and not winjob.SetInformationJobObject(job.h, 42, ctypes.byref(info), ctypes.sizeof(info)):
        raise winjob.WinError("enable job storage accounting")
    if not winjob.QueryInformationJobObject(job.h, 42, ctypes.byref(info), ctypes.sizeof(info), None):
        raise winjob.WinError("query job storage accounting")
    return (info.read.ops + info.write.ops, info.read.size + info.write.size)


class Sampler:
    """Job storage accounting spans all disks. Confirm only with complete counters and one active physical disk."""
    def __init__(self, totals=storage_totals, clock=time.monotonic):
        self.totals = totals
        self.clock = clock
        self.enabled = {}
        self.previous = {}
        self.disk = self.time = self.winner = None

    def observe(self, now, reading, jobs, worst, cfg):
        old, old_disk, old_time, old_winner = self.previous, self.disk, self.time, self.winner
        self.previous, self.disk, self.time, self.winner = {}, None, None, None
        self.enabled = {k: job for k, job in self.enabled.items() if jobs.get(k) is job}
        if not reading or not reading.get("disk_counters_complete") or not jobs:
            return None
        disks = reading["disks"]
        window = disks.get(worst)
        if disk_window_level(window, cfg) not in ("warn", "severe"):
            return None
        if any(w["reads_s"] or w["writes_s"] or w["queue"] for name, w in disks.items() if name != worst):
            return None
        end, seconds = reading["collected_monotonic"], window["seconds"]
        paired = reading.get("_job_storage")
        if paired is not None:
            capture_t, pre_totals = paired
            if not 0 < seconds <= cfg["level_seconds"] or abs(end - capture_t) > 0.10:
                return None
            if not all(k in pre_totals and pre_totals[k][0] is jobs[k] for k in jobs):
                return None
            totals = {k: pre_totals[k] for k in jobs}
            for k, job in jobs.items():
                self.enabled[k] = job
            if not 0 <= capture_t - end <= min(0.10, seconds / 10):
                return None
        else:
            # The job and PDH reads must describe the same interval. A tick blocked during a hang is unsuitable.
            if not 0 < seconds <= cfg["level_seconds"] or abs(end - now) > 0.10:
                return None
            disk_ops_chk = (window["reads_s"] + window["writes_s"]) * seconds
            disk_bytes_chk = (window["read_mib_s"] + window["write_mib_s"]) * (2**20) * seconds
            if disk_ops_chk < cfg["severe_min_reads"] or not disk_bytes_chk:
                return None
            totals = {}
            for key, job in jobs.items():
                try:
                    totals[key] = (job, *self.totals(job, self.enabled.get(key) is not job))
                    self.enabled[key] = job
                except OSError:
                    return None
            if not 0 <= self.clock() - end <= min(0.10, seconds / 10):
                return None
        disk_ops = (window["reads_s"] + window["writes_s"]) * seconds
        disk_bytes = (window["read_mib_s"] + window["write_mib_s"]) * (2**20) * seconds
        if disk_ops < cfg["severe_min_reads"] or not disk_bytes:
            return None
        self.previous, self.time, self.disk = totals, end, worst
        if old_disk != worst or old.keys() != totals.keys() or abs((end - old_time) - seconds) > 0.02:
            return None
        candidates = []
        sum_ops = sum_bytes = 0
        for key, (job, ops, size) in totals.items():
            previous_job, old_ops, old_size = old[key]
            if previous_job is not job or ops < old_ops or size < old_size:
                return None
            ops, size = ops - old_ops, size - old_size
            sum_ops += ops
            sum_bytes += size
            # PDH stores each rate rounded to one decimal place. Use the high end of each rounding interval.
            op_share = ops / (disk_ops + 0.1 * seconds)
            byte_share = size / (disk_bytes + 0.1 * 2**20 * seconds)
            if op_share > 0.5 and byte_share > 0.5:
                candidates.append((key, op_share, byte_share))
        # Significant differences between the disk and job accounting layers cannot support an attribution.
        if (sum_ops > disk_ops * 1.10 + 1 or sum_bytes > disk_bytes * 1.10 + 0.1 * 2**20 * seconds
                or len(candidates) != 1):
            return None
        key, op_share, byte_share = candidates[0]
        self.winner = key
        if key != old_winner:
            return None
        return {"target": key, "disk": worst, "windows": 2, "share_ops": round(min(1, op_share), 4),
                "share_bytes": round(min(1, byte_share), 4), "source": "job_storage_and_physical_disk"}
