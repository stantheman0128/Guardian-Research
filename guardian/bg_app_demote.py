"""Reversible dynamic priority demotion for background AI desktop apps.

When Cursor, Antigravity, the Claude desktop app, or the Codex desktop app sit outside the
foreground for at least ``grace_s`` seconds, their own ``normal``-priority processes (and
unmarked child helpers such as extension hosts, language servers, or indexers) are lowered
to ``below_normal`` CPU and ``low`` I/O priority — without putting them inside a Job Object.
As soon as the user switches back to that app, ``fast_foreground_check()`` restores every
birth-verified demoted PID to ``normal`` CPU and ``normal`` I/O priority.
"""
import os
import threading
import time

from . import providers as PV
from . import sensors
from . import winjob as wj
from .daemon_state import _interactive_exempt_reason, _set_process_priority, process_birth


class BackgroundAppDemoter:
    """Tracks and reversibly demotes background AI desktop apps while preserving foreground UX."""

    def __init__(
        self,
        *,
        grace_s=3.0,
        process_table_fn=None,
        image_path_fn=None,
        birth_fn=None,
        get_prio_fn=None,
        set_prio_fn=None,
        get_io_fn=None,
        set_io_fn=None,
        foreground_fn=None,
        exempt_fn=None,
        own_pid=None,
    ):
        self.grace_s = float(grace_s)
        self._table_fn = wj.process_table if process_table_fn is None else process_table_fn
        self._image_path_fn = wj.image_path if image_path_fn is None else image_path_fn
        self._birth_fn = process_birth if birth_fn is None else birth_fn
        self._get_prio_fn = wj.priority_class if get_prio_fn is None else get_prio_fn
        self._set_prio_fn = _set_process_priority if set_prio_fn is None else set_prio_fn
        self._get_io_fn = wj.io_priority if get_io_fn is None else get_io_fn
        self._set_io_fn = wj.set_io_priority if set_io_fn is None else set_io_fn
        self._foreground_fn = sensors.foreground if foreground_fn is None else foreground_fn
        self._exempt_fn = _interactive_exempt_reason if exempt_fn is None else exempt_fn
        self._own_pid = os.getpid() if own_pid is None else int(own_pid)

        self._demoted = {}        # pid -> {"app", "image", "birth", "prio_applied", "io_applied"}
        self._clamped = {}        # pid -> (image, birth)
        self._bg_since = {}       # app_name -> monotonic_t
        self._pid_app = {}        # pid -> app_name (from last sweep)
        self._demotions_total = 0
        self._restores_total = 0
        self._healed_total = 0
        self._last_heal_check = {}
        self._last_own = set()
        self._last_gov = set()
        self._last_table = {}
        self._lock = threading.Lock()

    def _matches_birth(self, pid, birth):
        if birth is None:
            return True
        cur = self._birth_fn(pid)
        return cur is not None and cur == birth

    def _restore_pid(self, pid, info, table=None):
        if table is not None:
            row = table.get(pid)
            if row is None or row[1].lower() != info["image"].lower():
                return False
        if not self._matches_birth(pid, info.get("birth")):
            return False
        restored = False
        if info.get("prio_applied"):
            if self._set_prio_fn(pid, "normal"):
                restored = True
        if info.get("io_applied"):
            if self._set_io_fn(pid, "normal"):
                restored = True
        return restored

    def _restore_app(self, app_name, reason, table=None):
        pids = [p for p, info in list(self._demoted.items()) if info["app"] == app_name]
        if not pids:
            return None
        restored = 0
        for p in pids:
            info = self._demoted.pop(p, None)
            if info is not None and self._restore_pid(p, info, table=table):
                restored += 1
        self._restores_total += restored
        return {
            "kind": "bg_app_restore",
            "target": app_name,
            "readback": {"restored_pids": restored, "tracked_pids": len(pids)},
            "reason": f"{app_name} {reason}: restored {restored}/{len(pids)} processes to normal",
        }

    def _resolve_fg_app(self, fg, table=None, cached_path=None):
        if not fg or not fg.get("pid"):
            return None
        fpid = int(fg["pid"])
        app = self._pid_app.get(fpid)
        if app:
            return app
        dem = self._demoted.get(fpid)
        if dem:
            return dem["app"]
        exe = fg.get("exe") or ""
        path_fn = cached_path if cached_path is not None else self._image_path_fn
        path = path_fn(fpid) if exe.lower() == "claude.exe" else None
        app = PV.protected_app(exe, path)
        if app:
            return app
        if table is not None and fpid in table:
            return PV.app_among(fpid, table, path_fn)
        return None

    def _heal_fg_app(self, app_name, pids, table, own, gov, cached_path):
        """Restore stuck below_normal/low direct UI processes of the foreground desktop app."""
        healed = 0
        checked = 0
        for pid in pids:
            if pid in own or pid in gov or pid in self._demoted or pid in self._clamped:
                continue
            row = table.get(pid)
            if row is None:
                continue
            image = row[1]
            path = cached_path(pid) if image.lower() == "claude.exe" else None
            if PV.protected_app(image, path) != app_name:
                continue
            checked += 1
            cur_prio = self._get_prio_fn(pid)
            cur_io = self._get_io_fn(pid)
            if cur_prio == "idle":
                continue
            did = False
            if cur_prio == "below_normal":
                if self._set_prio_fn(pid, "normal"):
                    did = True
            if cur_io in ("low", "very_low") and cur_prio in ("normal", "above_normal", "below_normal"):
                if self._set_io_fn(pid, "normal"):
                    did = True
            if did:
                healed += 1
        if healed:
            self._healed_total += healed
            return {
                "kind": "bg_app_heal",
                "target": app_name,
                "readback": {"healed_pids": healed, "checked_pids": checked},
                "reason": f"{app_name} foreground UI self-healed: raised {healed}/{checked} stuck processes to normal",
            }
        return None

    def fast_foreground_check(self, fg=None, own_pids=None, governed_pids=None):
        """Low-latency check restoring demoted (and self-healing stuck) foreground app UI processes."""
        fg = self._foreground_fn() if fg is None else fg
        with self._lock:
            fg_app = self._resolve_fg_app(fg)
            if not fg_app:
                return []
            self._bg_since.pop(fg_app, None)
            events = []
            ev = self._restore_app(fg_app, "returned to foreground")
            if ev is not None:
                events.append(ev)
            now = time.monotonic()
            if now - self._last_heal_check.get(fg_app, -1e9) >= 2.0:
                table = self._last_table or self._table_fn()
                if table:
                    own = (set(own_pids) if own_pids is not None else set(self._last_own)) | {self._own_pid} | set(wj.ancestors(self._own_pid, table))
                    gov = set(governed_pids) if governed_pids is not None else set(self._last_gov)
                    path_cache = {}

                    def cached_path(pid):
                        if pid not in path_cache:
                            path_cache[pid] = self._image_path_fn(pid)
                        return path_cache[pid]

                    cand = {int(fg["pid"])} | {p for p, a in self._pid_app.items() if a == fg_app}
                    if not self._pid_app:
                        for p, row in table.items():
                            img = row[1]
                            path = cached_path(p) if img.lower() == "claude.exe" else None
                            if PV.protected_app(img, path) == fg_app:
                                cand.add(p)

                    hev = self._heal_fg_app(fg_app, cand, table, own, gov, cached_path)
                    if hev is not None:
                        events.append(hev)
                    else:
                        self._last_heal_check[fg_app] = now
            return events

    def sweep(self, now, *, table=None, fg=None, own_pids=(), governed_pids=()):
        """Classify running AI desktop apps, restore the foreground one, and demote idle background ones."""
        if table is None:
            table = self._table_fn()
        if not table:
            # Snapshot outage: leave existing tracking untouched so later restore still succeeds.
            return []
        fg = self._foreground_fn() if fg is None else fg
        with self._lock:
            return self._sweep_locked(now, table, fg, own_pids, governed_pids)

    def _sweep_locked(self, now, table, fg, own_pids, governed_pids):
        events = []

        # Prune exited or PID-recycled entries.
        for p, info in list(self._demoted.items()):
            row = table.get(p)
            if row is None or row[1].lower() != info["image"].lower():
                self._demoted.pop(p, None)
        for p, (img, birth) in list(self._clamped.items()):
            row = table.get(p)
            if row is None or row[1].lower() != img.lower():
                self._clamped.pop(p, None)
            elif birth is not None and not self._matches_birth(p, birth):
                self._clamped.pop(p, None)

        own = set(own_pids) | {self._own_pid} | set(wj.ancestors(self._own_pid, table))
        gov = set(governed_pids)
        path_cache = {}

        def cached_path(pid):
            if pid not in path_cache:
                path_cache[pid] = self._image_path_fn(pid)
            return path_cache[pid]

        by_app = {}
        new_pid_app = {}
        for pid in table:
            app = PV.app_among(pid, table, cached_path)
            if app:
                by_app.setdefault(app, []).append(pid)
                new_pid_app[pid] = app
        self._pid_app = new_pid_app
        self._last_table = table
        self._last_own = set(own)
        self._last_gov = set(gov)

        fg_app = self._resolve_fg_app(fg, table=table, cached_path=cached_path)
        if fg_app:
            self._bg_since.pop(fg_app, None)
            ev = self._restore_app(fg_app, "returned to foreground", table=table)
            if ev is not None:
                events.append(ev)
            hev = self._heal_fg_app(fg_app, by_app.get(fg_app, ()), table, own, gov, cached_path)
            if hev is not None:
                events.append(hev)

        live_apps = set(by_app)
        for stale_app in [a for a in self._bg_since if a not in live_apps]:
            self._bg_since.pop(stale_app, None)

        for app_name, pids in sorted(by_app.items()):
            if app_name == fg_app:
                continue
            since = self._bg_since.setdefault(app_name, now)
            if now - since < self.grace_s:
                continue
            had_demoted = sum(1 for info in self._demoted.values() if info["app"] == app_name)
            newly_demoted = 0
            for pid in pids:
                if pid in own or pid in gov or pid in self._demoted or pid in self._clamped:
                    continue
                if self._exempt_fn(pid, table, cached_path):
                    continue
                image = table[pid][1]
                cur_prio = self._get_prio_fn(pid)
                cur_io = self._get_io_fn(pid)
                if cur_prio != "normal" and cur_io != "normal":
                    continue
                did_prio = False
                did_io = False
                if cur_prio == "normal":
                    did_prio = bool(self._set_prio_fn(pid, "below_normal"))
                if cur_io == "normal":
                    did_io = bool(self._set_io_fn(pid, "low"))
                rb_prio = self._get_prio_fn(pid) if cur_prio == "normal" else cur_prio
                prio_applied = (cur_prio == "normal" and rb_prio == "below_normal")
                io_applied = (cur_io == "normal" and did_io)
                birth = self._birth_fn(pid)
                if prio_applied or io_applied:
                    self._demoted[pid] = {
                        "app": app_name,
                        "image": image,
                        "birth": birth,
                        "prio_applied": prio_applied,
                        "io_applied": io_applied,
                    }
                    newly_demoted += 1
                    self._demotions_total += 1
                elif cur_prio == "normal" and rb_prio == "normal":
                    # Outer job (e.g. Claude/Codex app's own job) clamps priority; avoid retrying every sweep.
                    self._clamped[pid] = (image, birth)
            if had_demoted == 0 and newly_demoted > 0:
                total_app = sum(1 for info in self._demoted.values() if info["app"] == app_name)
                events.append({
                    "kind": "bg_app_demote",
                    "target": app_name,
                    "readback": {"demoted_pids": total_app, "newly_demoted": newly_demoted},
                    "reason": f"{app_name} in background >= {self.grace_s:g}s: demoted {total_app} normal processes to below_normal/low",
                })
        return events

    def restore_all(self, reason="restored"):
        """Restore every birth-verified demoted PID across all apps and clear tracking caches."""
        with self._lock:
            apps = sorted({info["app"] for info in self._demoted.values()})
            events = []
            for app_name in apps:
                ev = self._restore_app(app_name, reason)
                if ev is not None:
                    events.append(ev)
            self._demoted.clear()
            self._clamped.clear()
            self._bg_since.clear()
            return events

    def status(self):
        with self._lock:
            by_app = {}
            for info in self._demoted.values():
                by_app[info["app"]] = by_app.get(info["app"], 0) + 1
            return {
                "enabled": True,
                "grace_s": self.grace_s,
                "demoted_pids": len(self._demoted),
                "clamped_pids": len(self._clamped),
                "by_app": by_app,
                "demotions_total": self._demotions_total,
                "restores_total": self._restores_total,
                "healed_total": self._healed_total,
            }
