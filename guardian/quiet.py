"""Night ceiling for main. Lumen's lease can only reduce budgets, never grant work."""
from contextlib import closing
import json
import math
import os
from pathlib import Path
import sqlite3
from statistics import median
import threading
import time

from .thermal import Direct, hardware, number


def lease(folder, now, previous=0):
    try:
        data = json.loads((folder / "guardian-lease.json").read_bytes()[:512])
        start, end = data["issued"], data["until"]
        if data["version"] == 1 and 0 <= now - start <= 35 and now < end <= start + 35:
            return end
    except OSError:
        return previous if now < previous <= now + 35 else 0
    except (ValueError, TypeError, KeyError, OverflowError):
        pass
    return 0


def sample(home, now):
    """Offline SQLite replay only. The main controller uses shared memory."""
    def query(file, fields, ts):
        uri = (home / (file + ".sqlite3")).as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.015)) as db:
            return db.execute(f"SELECT {fields} FROM samples WHERE {ts} BETWEEN ? AND ? ORDER BY t DESC LIMIT 8",
                              (now - 60, now)).fetchall()

    try:
        rows = query("cpu-telemetry", "t,temp,watts,rpm,throttle,cpu", "t")
        reading = hardware(rows, now)
        if reading:
            return reading
    except (OSError, sqlite3.Error, ValueError, TypeError):
        pass
    try:
        rows = query("cpu-backup", "msi_t,temp_c,usage_pct", "msi_t")
        rows = [r for r in rows if now-r[0] <= 30 and number(r[1], 1, 120)]
        if rows and now - rows[0][0] <= 30:
            return dict(source="MSI", t=rows[0][0], temp=median(r[1] for r in rows), watts=None,
                        rpm=None, cpu=rows[0][2] if number(rows[0][2], 0, 100) else None, emergency=rows[0][1] >= 90)
    except (OSError, sqlite3.Error, ValueError, TypeError):
        pass
    return dict(source="none", t=0, temp=None, watts=None, rpm=None, cpu=None, emergency=False)


def describe(data):
    parts = [f"{data[k]:.0f}{unit}" for k, unit in (("temp", "°C"), ("watts", " W"), ("rpm", " RPM"),
                                                    ("cpu", "% CPU")) if data.get(k) is not None]
    if data.get("source") == "LHM":
        prefix = "LHM (CPU-only) · " if data.get("mode") == "cpu_only" else "LHM · "
        return prefix + " · ".join(parts)
    return " · ".join(parts) if data.get("source") == "HW" else ("MSI · " + " · ".join(parts) if parts else "無新鮮讀數")


def write_status(folder, row):
    tmp = folder / "guardian-status.tmp"
    tmp.write_text(json.dumps(row, allow_nan=False), encoding="utf-8")
    tmp.replace(folder / "guardian-status.json")


class Bridge:
    """No filesystem operations under the daemon lock. Slow writes never delay lease refresh."""
    def __init__(self, folder):
        self.folder = folder
        self.snapshot = (0, 0, False)
        self.pending = None
        self.condition = threading.Condition()

    def refresh(self, now):
        last, previous, seen = self.snapshot
        end = lease(self.folder, now, previous if last <= now else 0)
        self.snapshot = (now, end, seen or bool(end) or (self.folder / "guardian-lease.json").exists())

    def poll(self, stop):
        while not stop.is_set():
            try:
                self.refresh(time.time())
            except OSError:
                pass
            stop.wait(1 if self.snapshot[1] else 3)

    def publish(self, row):
        with self.condition:
            self.pending = row
            self.condition.notify()

    def wake(self):
        with self.condition:
            self.condition.notify_all()

    def writer(self, stop):
        while not stop.is_set():
            with self.condition:
                self.condition.wait_for(lambda: self.pending is not None or stop.is_set())
                if stop.is_set():
                    return
                row, self.pending = self.pending, None
            try:
                write_status(self.folder, row)
            except (OSError, ValueError):
                pass


class Quiet:
    def __init__(self, home, folder=None, *, live=False):
        self.home = home
        self.folder = folder or Path(os.environ["LOCALAPPDATA"]) / "LumenTray"
        self.direct = Direct() if live else None
        self.bridge = Bridge(self.folder) if live else None
        self.last_gap = None
        self.until = self.next_sample = self.next_report = self.next_lease = self.next_raise = 0
        self.active = self.pressure = False
        self.limit = self.warm = self.cool = self.manual = None
        self.data, self.reason = {}, "一般"
        self.last_t = 0
        self.last_drop = None

    @property
    def phase(self):
        if self.active:
            return "night_active"
        return "recovering" if self.limit is not None else "idle"

    def ceiling_percent(self):
        """Current night/recovery/manual ceiling percent, or None when idle."""
        if self.active:
            vals = [v for v in (self.limit, self.manual) if v is not None]
            return min(vals) if vals else None
        return self.limit

    def status(self, now):
        stamp = self.data.get("t")
        return dict(self.data, transport="shared_memory" if self.direct else "replay",
                    age_s=round(now-stamp, 2) if stamp and now >= stamp else None,
                    fallback=self.direct.error if self.direct else None, last_tick_gap=self.last_gap)

    def regulate(self, data, now, base=95):
        """Only thermal data affects the night ceiling. CPU usage remains diagnostic."""
        self.data = data
        # Do not bank unused increments above the regular controller's allowance.
        ceiling = max(20, min(95, base))
        cap = min(ceiling, 40 if self.limit is None else self.limit)
        if data["source"] == "none" or data["emergency"]:
            self.limit = 10
            self.pressure = bool(data["emergency"])
            self.reason = "溫度或風扇警示" if self.pressure else "感測中斷"
            self.warm = self.cool = None
            return
        if data["source"] == "MSI":
            self.limit = 15
            self.pressure = False
            self.reason = "MSI 備援"
            self.warm = self.cool = None
            return
        rpm, temp, watts = data["rpm"], data["temp"], data["watts"]
        last_rpm = data.get("last_rpm", rpm)
        last_temp, last_watts = data.get("last_temp", temp), data.get("last_watts", watts)
        fan_available = data.get("fan_available", True)
        rapid = ("轉速" if (last_rpm or 0) >= 2000 else "溫度" if last_temp >= 70 else
                 "功耗" if last_watts >= 65 else None)
        warm = ("轉速" if (rpm or 0) > 1800 else "溫度" if temp > 62 else
                "功耗" if watts > 55 else None)
        if fan_available:
            green = (last_rpm is not None and rpm is not None and rpm <= 1700 and temp <= 58 and watts <= 50)
            target_ceiling = ceiling
        else:
            # CPU-only mode (no motherboard/NCT6701D tachometer): never false-alarm on missing RPM,
            # allow cool recovery from thermal drop, and conservatively cap ceiling at <= 40%.
            green = (temp <= 58 and watts <= 50)
            target_ceiling = min(ceiling, 40)
            cap = min(cap, target_ceiling)
        if rapid or warm:
            self.cool = None
            if self.warm is None:
                self.warm = now
            sustained = now - self.warm >= 20
            self.pressure = self.pressure or sustained
            self.reason = (rapid or warm) + ("偏高" if rapid else "升高")
            if rapid or sustained:
                # A severe reading drops the ceiling once per distinct sample.
                if self.last_drop != data["t"]:
                    cap = min(cap, max(20, cap - (20 if rapid else 10)))
                    self.last_drop = data["t"]
                if sustained:
                    self.warm = now
        else:
            self.pressure = False
            self.warm = None
            if not fan_available:
                self.reason = "僅CPU監測" if green else "舒適(無風扇讀值)"
            else:
                self.reason = "安靜" if green else ("等待轉速" if last_rpm is None else "舒適")
            if not green:
                self.cool = None
            elif self.cool is None:
                self.cool = now
            elif now - self.cool >= 60 and cap < target_ceiling:
                cap = min(target_ceiling, cap + 10)
                self.cool = now
        self.limit = cap

    def next_increase(self, now, base):
        """Seconds of remaining headroom observation, not a promise of a grant."""
        if self.reason != "安靜" or not self.active or self.cool is None or self.limit is None or self.limit >= min(base, 95):
            return None
        if self.manual is not None and self.manual <= self.limit:
            return None
        return max(0, math.ceil(self.cool + 60 - now))

    def display_reason(self, now, base):
        if self.active and self.manual is not None and self.manual < min(base, self.limit):
            return "手動限制"
        if self.active and base < self.limit:
            return "一般上限"
        left = self.next_increase(now, base)
        if left is not None:
            return f"安靜 約{left}秒↑" if left else "等待調升"
        if self.active and self.reason == "安靜" and self.limit >= min(base, 95):
            return "安靜 · 已達上限"
        return self.reason

    def update(self, now, base, busy=None):
        if self.direct and self.last_t and now - self.last_t > 5:
            self.last_gap = {"t": int(now), "seconds": round(now-self.last_t, 2)}
            self.cool = self.warm = None
            self.next_sample = 0
        if now < self.last_t:
            self.data = {}
            self.until = 0
            self.next_raise = 0
            if self.direct:
                self.direct = Direct()
        if now < self.last_t or now - self.last_t > 40:
            self.next_lease = self.next_sample = self.next_report = 0
            self.cool = self.warm = None
        self.last_t = now
        if self.bridge:
            checked, end, seen = self.bridge.snapshot
            self.until = end if checked <= now + 5.0 and now < end else 0
        elif now >= self.next_lease:
            self.until = lease(self.folder, now, self.until)
            self.next_lease = now + (1 if self.until else 3)
        want = now < self.until
        if want != self.active:
            self.active = want
            self.pressure = False
            self.cool = self.warm = self.manual = None
            self.next_sample = self.next_report = 0
            if want:
                self.limit = min(40, self.limit or 40)
            else:
                self.limit = min(self.limit or base, base)
                self.reason = "恢復中"
                self.next_raise = now + 10
        if now >= self.next_sample:
            self.next_sample = now + (10 if want else 30)
            if want or (seen if self.bridge else (self.folder / "guardian-lease.json").exists()):
                cpu = round(busy*100, 2) if number(busy, 0, 1) else None
                reading = self.direct.read(now, cpu) if self.direct else sample(self.home, now)
                # Hold only within the producer timestamp's lifetime. Never bank a raise during a gap.
                if (want and not reading["emergency"] and self.data.get("source") in ("HW", "LHM", "MSI")
                        and (reading["source"] == "none" or
                             (reading["source"] == "MSI" and self.data["source"] in ("HW", "LHM")))
                        and 0 <= now - self.data["t"] <= 30):
                    self.next_sample = min(now + 2, self.data["t"] + 30.01)
                    self.cool = None
                    if not self.data["emergency"]:
                        self.reason = "感測重讀中"
                    return
                self.data = reading
                if want:
                    self.regulate(self.data, now, base)
                    if reading["source"] != "none":
                        self.next_sample = min(self.next_sample, reading["t"] + 30.01)
        if not want and self.limit is not None:
            if now >= self.next_raise:
                self.limit += 5
                self.next_raise = now + 10
            if self.limit >= base:
                self.limit = None
                self.reason = "一般"

    def effective(self, base):
        return min(base, self.limit if self.limit is not None else base,
                   self.manual if self.manual is not None else base)

    def defer(self, run, now):
        # Only new, sizeable commands. Do not starve a long queue behind external load.
        return (self.active and self.pressure and 0 <= now - run.t_request < 120
                and (run.est_gib >= 2 or (run.est_s or 0) >= 60))

    def report(self, daemon, now):
        if now < self.next_report or not self.data:
            return
        self.next_report = now + (10 if self.active or self.limit else 30)
        cap = daemon.active_pool_cap_percent() if hasattr(daemon, "active_pool_cap_percent") else daemon.effective_cap()
        budget = (daemon.active_pool_cap_cores() if hasattr(daemon, "active_pool_cap_cores")
                  else cap * daemon.world / 100)
        verified = False
        try:
            actual = daemon.root.cpu().get("cores")
            if budget is None:
                verified = bool(daemon.control and actual is None)
            else:
                verified = (daemon.control and actual is not None and abs(actual - budget) < .02 and
                            all(s.job.cpu().get("cores", float("inf")) <= budget + .02
                                for s in daemon.sessions.values() if s.desktop and s.cls != "exempt"))
            outside = daemon.outside if isinstance(daemon.outside, dict) else {}
            row = dict(outside_cores=outside.get("cores"), t=int(now), night=self.active, cap=cap, verified=verified,
                       reason=self.display_reason(now, daemon.cap.cap), thermal_reason=self.reason,
                       next_increase_s=self.next_increase(now, daemon.cap.cap), base=daemon.cap.cap,
                       sensors=describe(self.data), pool=round(daemon.pool_cores, 2), data=self.status(now),
                       root_cores=actual, ceiling=self.limit, pressure=self.pressure)
            if self.bridge:
                self.bridge.publish(row)
            else:
                write_status(self.folder, row)
        except (OSError, ValueError):
            pass
