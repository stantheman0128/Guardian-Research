"""Read-only snapshots of HWiNFO, GuardianSensors and Afterburner. No file or database access."""
from collections import deque
import ctypes as c
from functools import cache
import math
from statistics import median
import struct
import time


HW = struct.Struct("<4sIIq6I")
MSI = struct.Struct("<4s5I")
LHM = struct.Struct("<qq4fq")
LHM_MODES = ("cpu_only", "motherboard")


def read_lhm_frame(now):
    """Unpack Local\\GuardianLhm7700V1 and distinguish absent (NaN/CPU-only) vs stopped (0..299) vs missing RPM."""
    block = _snapshot(r"Local\GuardianLhm7700V1", LHM, lambda _: LHM.size)
    seq, ms, temp, watts, rpm, chassis, end = LHM.unpack(block)
    stamp = ms / 1000
    if not seq or seq != end or seq % 2 or not 0 <= now - stamp <= 12:
        raise ValueError("LHM stale or updating")
    if not 1 < temp <= 120 or not 0 < watts <= 300:
        raise ValueError("LHM invalid")
    if math.isnan(rpm) and math.isnan(chassis):
        return stamp, temp, watts, None, None, "absent"
    if not (rpm > 0 or chassis > 0):
        raise ValueError("LHM invalid")
    rpm_out = rpm if number(rpm, 300, 6000) else None
    chassis_out = chassis if number(chassis, 300, 6000) else None
    if rpm_out is not None:
        fan_state = "ok"
    elif isinstance(rpm, (int, float)) and math.isfinite(rpm) and rpm < 300:
        fan_state = "stopped"
    else:
        fan_state = "missing"
    return stamp, temp, watts, rpm_out, chassis_out, fan_state


def read_lhm(now):
    return read_lhm_frame(now)[:5]


@cache
def _kernel():
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.OpenFileMappingW.restype = kernel.MapViewOfFile.restype = c.c_void_p
    return kernel


def _snapshot(name, header, length):
    kernel = _kernel()
    handle = kernel.OpenFileMappingW(4, 0, name)
    if not handle:
        raise RuntimeError("unavailable")

    def view(size):
        ptr = kernel.MapViewOfFile(c.c_void_p(handle), 4, 0, 0, c.c_size_t(size))
        if not ptr:
            raise RuntimeError("mapping")
        try:
            return c.string_at(ptr, size)
        finally:
            kernel.UnmapViewOfFile(c.c_void_p(ptr))

    try:
        for _ in range(2):
            start = view(header.size)
            buf = view(length(start))
            if start == buf[:header.size] == view(header.size):
                return buf
        raise RuntimeError("updating")
    finally:
        kernel.CloseHandle(c.c_void_p(handle))


def _hw_size(buf):
    sig, version, _, _, so, ss, sn, ro, rs, rn = HW.unpack_from(buf)
    end = ro + rs * rn
    if (sig != b"HWiS" or version != 2 or so < HW.size or ss < 264 or rs < 316
            or not sn or not rn or so + ss * sn > ro or end > 16_000_000):
        raise ValueError("layout")
    return end


def decode_hw(buf):
    if len(buf) != _hw_size(buf):
        raise ValueError("length")
    _, _, _, t, so, ss, sn, ro, rs, rn = HW.unpack_from(buf)

    def text(i):
        return buf[i:i+128].split(b"\0", 1)[0].decode("cp1252", "replace")

    groups = [text(so + i * ss + 8) for i in range(sn)]
    rows = []
    for i in range(ro, ro + rs * rn, rs):
        typ, idx = struct.unpack_from("<II", buf, i)
        if idx >= sn:
            raise ValueError("sensor index")
        rows.append((groups[idx], text(i + 12), typ, struct.unpack_from("<d", buf, i + 284)[0]))
    return t, rows


def raw():
    return decode_hw(_snapshot(r"Global\HWiNFO_SENS_SM2", HW, _hw_size))


def _msi_size(buf):
    sig, version, off, n, size, _ = MSI.unpack_from(buf)
    if sig != b"MHAM" or version != 0x20000 or off != 32 or size != 1324 or not 0 < n <= 512:
        raise ValueError("layout")
    return off + n * size


def decode_msi(buf, now):
    if len(buf) != _msi_size(buf):
        raise ValueError("length")
    _, _, off, _, size, t = MSI.unpack_from(buf)
    if not 0 <= now - t <= 8:
        raise ValueError("stale")
    fields = ("CPU temperature", "CPU power", "CPU clock", "CPU usage")
    vals = {}
    for i in range(off, len(buf), size):
        name = buf[i:i+260].split(b"\0", 1)[0].decode("ascii", "replace")
        if name in fields:
            vals[name] = struct.unpack_from("<f", buf, i + 1300)[0]
    row = [vals.get(x) for x in fields]
    for i, hi in enumerate((120, 350, 7000, 101)):
        if row[i] is not None and not 0 <= row[i] <= hi:
            row[i] = None
    if not row[0]:
        raise ValueError("temperature")
    return (t, *row)


def read_msi():
    return decode_msi(_snapshot("MAHMSharedMemory", MSI, _msi_size), time.time())


def cpu_reading(stamp, rows, cpu):
    temp = watts = fan = None
    flags = []
    for group, label, typ, value in rows:
        if group.startswith("CPU [#0]"):
            if typ == 1 and label == "CPU (Tctl/Tdie)":
                temp = value
            elif typ == 5 and label == "CPU Package Power":
                watts = value
            elif typ == 8 and label.startswith("Thermal Throttling"):
                flags.append(value)
        elif group.startswith("ASUS PRIME B840M-A WIFI") and typ == 3 and label == "CPU":
            fan = value
    if temp is None or not 1 <= temp <= 120 or watts is None or not 0 <= watts <= 300:
        raise ValueError("temperature or power")
    if not flags or not all(math.isfinite(x) for x in flags):
        raise ValueError("thermal flags")
    return stamp, temp, watts, fan, any(flags), cpu


def number(v, lo, hi):
    return isinstance(v, (float, int)) and lo <= v <= hi


def hardware(rows, now, *, fan_monitored=True):
    """Newest first. Use medians for control, keep the latest sample for fast backoff."""
    rows = [r for r in rows if 0 <= now-r[0] <= 60 and number(r[1], 1, 120) and number(r[2], 0, 300)]
    if not rows or now-rows[0][0] > 30:
        return None
    recent = [r for r in rows if now-r[0] <= 30]
    fans = [r[3] for r in recent if number(r[3], 300, 6000)]
    cpus = [r[5] for r in recent if number(r[5], 0, 100)]
    latest = rows[0]
    latest_rpm = latest[3]
    if not fan_monitored:
        fan_status = "absent"
    elif number(latest_rpm, 300, 6000):
        fan_status = "ok"
    elif isinstance(latest_rpm, (int, float)) and math.isfinite(latest_rpm) and latest_rpm < 300:
        fan_status = "stopped"
    else:
        fan_status = "missing"
    fan_emergency = (fan_monitored and len(rows) >= 3 and all(not number(r[3], 300, 6000) for r in rows[:3]))
    return dict(source="HW", t=latest[0], temp=median(r[1] for r in recent),
                watts=median(r[2] for r in recent), cpu=median(cpus) if cpus else None,
                rpm=median(fans) if fans else None, last_temp=latest[1], last_watts=latest[2],
                last_rpm=latest_rpm if number(latest_rpm, 300, 6000) else None,
                fan_status=fan_status, fan_available=bool(fan_monitored),
                emergency=latest[1] >= 90 or any(r[4] for r in rows[:2]) or fan_emergency)


class Direct:
    """Only distinct producer timestamps count. Never refresh a stale frame on a retry."""
    def __init__(self):
        self.rows = deque(maxlen=8)
        self.lhm_rows = deque(maxlen=8)
        self.lhm_mode = None
        self.msi_t = 0
        self.error = None

    def read(self, now, cpu):
        try:
            stamp, rows = raw()
            if not 0 <= now - stamp <= 9:
                raise ValueError("stale")
            if self.rows and stamp <= self.rows[0][0]:
                raise ValueError("repeated")
            self.rows.appendleft(cpu_reading(stamp, rows, cpu))
            self.error = None
            return hardware(self.rows, now)
        except (RuntimeError, OSError, ValueError, struct.error) as exc:
            self.error = "HW: " + str(exc)
        try:
            stamp, temp, watts, rpm, _, fan_state = read_lhm_frame(now)
            fan_monitored = (fan_state != "absent")
            mode = "motherboard" if fan_monitored else "cpu_only"
            if self.lhm_mode is not None and self.lhm_mode != mode:
                self.lhm_rows.clear()
            self.lhm_mode = mode
            if self.lhm_rows and stamp <= self.lhm_rows[0][0]:
                raise ValueError("repeated")
            self.lhm_rows.appendleft((stamp, temp, watts, rpm, None, cpu))
            data = hardware(self.lhm_rows, now, fan_monitored=fan_monitored)
            data.update(source="LHM", mode=mode, fan_status=fan_state, fan_available=fan_monitored,
                        transport="shared_memory", throttle_available=False)
            return data
        except (RuntimeError, OSError, ValueError, struct.error, AttributeError) as exc:
            self.error += " / LHM: " + str(exc)
        try:
            stamp, temp, _, _, _ = read_msi()
            # An MSI frame checked during HW grace may still be valid when grace ends.
            # Reusing its original timestamp cannot extend its lifetime or permit a ramp.
            if not 0 <= now - stamp <= 8 or stamp < self.msi_t:
                raise ValueError("stale or regressed")
            self.msi_t = stamp
            return dict(source="MSI", t=stamp, temp=temp, cpu=cpu, watts=None, rpm=None,
                        fan_status="absent", fan_available=False, emergency=temp >= 90)
        except (RuntimeError, OSError, ValueError, struct.error) as exc:
            self.error += " / MSI: " + str(exc)
            return dict(source="none", t=0, temp=None, watts=None, rpm=None, cpu=cpu,
                        fan_status="absent", fan_available=False, emergency=False)
