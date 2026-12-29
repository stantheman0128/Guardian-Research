"""Scheduler probe: a Normal-priority thread that wakes every frame and does a little work, like a video player.

It runs outside the agent pool and emits a window after at least 60 scheduled slots.
frames counts attempts, dropped counts late attempts, skipped counts unstarted slots.
loss_pct uses all known slots. unknown_s reports discarded intervals separately.
It measures whether a Normal-priority foreground thread still gets the CPU on time; it does not see the GPU,
the display pipeline or a browser. Cost: about 1 ms of work per 16.7 ms frame, so 6% of one core.
Usage: python -I probe.py [work_ms] [--mem-touch-mib N]
"""
import json
import mmap
import struct
import sys
import time

FRAME = 1 / 60


def spin(seconds):
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        pass


def parse_args(argv):
    work_ms = 1.0
    mem_touch_mib = 0
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--mem-touch-mib" and i + 1 < len(argv):
            mem_touch_mib = max(0, int(argv[i + 1]))
            i += 2
            continue
        if tok.startswith("--mem-touch-mib="):
            mem_touch_mib = max(0, int(tok.split("=", 1)[1]))
            i += 1
            continue
        if not tok.startswith("-"):
            work_ms = float(tok)
        i += 1
    return work_ms, mem_touch_mib


def idle_input():
    import ctypes as c
    class Last(c.Structure):
        _fields_ = [('size', c.c_uint32), ('tick', c.c_uint32)]
    info = Last(c.sizeof(Last), 0)
    query = c.windll.user32.GetLastInputInfo
    ticks = c.windll.kernel32.GetTickCount
    def inactive():
        if not query(c.byref(info)):
            return False
        return 30000 <= ((ticks() - info.tick) & 0xffffffff) < 0x80000000
    return inactive


def idle_frame(now, deadline, lease, cooldown, frame, idle):
    return (now < lease <= now + 1.5 and now >= cooldown and frame % 3 != 0
            and now - deadline < .0005 and idle())


def main():
    work_ms, mem_touch_mib = parse_args(sys.argv[1:])
    work = work_ms / 1000
    buf = None
    offset = 0
    if mem_touch_mib > 0:
        nbytes = mem_touch_mib * 1024 * 1024
        buf = bytearray(nbytes)
        pages = nbytes // 4096
        buf[::4096] = bytes(b"\x01") * pages  # pre-fault every 4 KiB page once
    lease = None
    cooldown = 0.0
    relaxed = 0
    idle = None
    tag = next((a.partition("=")[2] for a in sys.argv if a.startswith("--adaptive=")), None)
    if tag:
        try:
            lease = mmap.mmap(-1, 8, tagname=tag, access=mmap.ACCESS_READ)
            idle = idle_input()
        except (OSError, AttributeError, ValueError):
            idle = None
    # Keep a fixed time grid. A late attempt owns exactly one slot. Count
    # any *other* elapsed slots separately, without running catch-up bursts.
    origin = time.perf_counter() + FRAME
    nxt = origin
    index = window_start = 0
    unknown_s = 0.0
    lags, frames, dropped, mem_touches = [], 0, 0, []
    while True:
        d = nxt - time.perf_counter()
        if d > 0:
            time.sleep(d)
        begin = time.perf_counter()
        # Keep the actual deadline, 60 Hz, all DDR probes and every third full spin.
        # Yield part of idle work; an oversleep is counted, never subtracted.
        if idle and work >= .001 and idle_frame(
                begin, nxt, struct.unpack("<d", lease[:])[0], cooldown, frames, idle):
            time.sleep(.00055)
            spin(max(0, begin + work - time.perf_counter()))
            relaxed += 1
        else:
            spin(work)
        fin = time.perf_counter()
        if fin - nxt > work + .003:
            cooldown = fin + 5
        after_frame = fin
        if fin - nxt <= 5.0 and buf is not None and (frames % 3 == 0):
            t_m0 = time.perf_counter()
            _ = buf[offset::4096]
            mem_touches.append((time.perf_counter() - t_m0) * 1000)
            offset = (offset + 64) & 4032
            after_frame = time.perf_counter()
        if after_frame - nxt > 5.0:
            relaxed = 0
            # The unfinished window has unknown coverage, including any
            # partial samples. Report the blind interval upon recovery.
            unknown_s += after_frame - (origin + window_start * FRAME - FRAME)
            lags, frames, dropped, mem_touches = [], 0, 0, []
            nxt = origin = after_frame + FRAME
            index = window_start = 0
            offset = 0
            continue
        lags.append((fin - nxt) * 1000)
        frames += 1
        if fin > nxt + FRAME:
            dropped += 1
        index = max(index + 1, int((after_frame - origin) / FRAME))
        nxt = origin + index * FRAME
        slots = index - window_start
        if slots >= 60:
            lags.sort()
            out = {"t": time.time(), "frames": frames, "dropped": dropped,
                   "slot_count": slots, "skipped": slots - frames,
                   "on_time": frames - dropped, "slot_span_s": round(slots * FRAME, 6),
                   "loss_pct": round(100 * (slots - frames + dropped) / slots, 3),
                   "unknown_s": round(unknown_s, 6),
                   "drop_pct": round(100 * dropped / max(1, frames), 1),
                   "lag_p95_ms": round(lags[min(len(lags) - 1, int(0.95 * len(lags)))], 1),
                   "lag_max_ms": round(lags[-1], 1)}
            if idle:
                out["idle_yield_frames"] = relaxed
                relaxed = 0
            if mem_touches:
                mem_touches.sort()
                out["mem_touch_p95_ms"] = round(mem_touches[min(len(mem_touches) - 1, int(0.95 * len(mem_touches)))], 2)
                out["mem_touch_max_ms"] = round(mem_touches[-1], 2)
            try:
                print(json.dumps(out), flush=True)
            except OSError:
                return  # the daemon went away
            lags, frames, dropped, mem_touches = [], 0, 0, []
            window_start = index
            unknown_s = 0.0


if __name__ == "__main__":
    main()
