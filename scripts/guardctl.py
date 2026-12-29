#!/usr/bin/env python3
"""Control a running Guardian from any terminal (the dashboard calls the same API).

  guardctl status
  guardctl overview    on-demand session, disk, cache and legacy summaries
  guardctl changes     advance one local metadata inventory step when idle
  guardctl agy-output                               inspect global hook and recent large task logs (local only)
  guardctl pause claude/s1 | resume claude/s1 | class claude/s1 focus
  guardctl class claude/s1 exempt [minutes]     no session cap, queue gates skipped, new runs outside the pool
  guardctl queue-order sjf                      class_fifo (default), fifo, sjf, hrrn or fair
  guardctl pause-provider codex | resume-provider codex
  guardctl memory-budget 6 | memory-budget off  agents' private commit together; under pressure trim, then pause
  guardctl memory-trim on|off | memory-pause on|off | memory-limit 8 | memory-limit off   (the limit fails allocations)
  guardctl memory-reserve 12 | memory-reserve off   commit headroom the agents' jobs may not take (next tick)
  guardctl memory-reserve-engage 7.5 | memory-reserve-engage always   hold the reserve's limits only under this spare
  guardctl memory-session-floor 2 | memory-session-floor off   size a session may reach inside the reserve
  guardctl cap 40 | world 10 | hold on | hold off | inject degraded 30 | priority normal | allocator off
  guardctl desktop off | desktop on                 desktop jobs for the Claude and Codex apps' CLIs
  guardctl cancel <run_id> | rollback | resume-control | shutdown
  guardctl adopt <pid> <provider> [session]     take in a CLI that is already running and has no hook
"""
import argparse
import json
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardian.client import home_dir
from guardian.disk_episode import display, read_current


def call(instance, path, body=None):
    home = home_dir(instance)
    port = json.loads((home / "daemon.json").read_text(encoding="utf-8"))["port"]
    token = (home / "http-token").read_text(encoding="ascii").strip()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method="POST" if body is not None else "GET",
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Guardian-Token": token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        # the daemon answers an error with {"error": text}: one line instead of a traceback, and never the token
        try:
            why = json.loads(e.read()).get("error")
        except (ValueError, AttributeError, OSError):
            why = None
        raise SystemExit(f"guardctl: {path} answered {e.code}: {why or e.reason}")


def disk_line(d):
    """The disk rule: the worst disk's last window, the stall level, the agents' share of the I/O bytes, and the steps."""
    w = d.get("window")
    where = (f"disk {d['disk']} busy {w['busy']:.0f}%  read {w['read_ms']:g} ms  write {w['write_ms']:g} ms  "
             f"queue {w['queue']}" if w else f"disk readings {d['reader']}" + (f" ({d['error']})" if d.get("error")
                                                                               else ""))
    share = "-" if d.get("share") is None else f"{d['share']:.2f}"
    steps = "+".join(d["steps"]) or "none"
    out = (f"{where}  stall {d.get('experience') or '-'}  agents' I/O share {share}  "
           f"steps {steps}, {d['rung']} taken" + (f" on {d['target']}" if d.get("target") else ""))
    if d.get("rate_cap_refused"):
        out += f"  rate cap refused by {', '.join(d['rate_cap_refused'])}"
    return out + "".join(f"\n  {n}" for n in d.get("notes") or [])


def summary(s):
    ex = s["experience"]
    foreground = s.get("foreground_experience") or ex
    foreground_text = f"  foreground {foreground['level']} ({foreground['kind']})" if ex != foreground else ""
    lines = [f"mode {s['mode']}  cap {s['cap']:.0f}% of {s['world_cpus']} CPUs = {s['cap_cores']} cores  "
             f"pool {s['pool_cores']} cores  priority {s['pool_priority']}  "
             f"desktop jobs {'on' if s.get('desktop') else 'off'}",
             f"RAM available {s['available_gib']} GiB  commit headroom {s['commit_headroom_gib']} GiB  "
             f"admission {'open' if s['admission']['open'] else 'closed ' + s['admission']['reason']}"
             f"{'  HOLD' if s['admission']['hold'] else ''}  queue order {s.get('queue_order')}",
             f"experience {ex['level']} ({ex['kind']}){foreground_text}  probe {foreground.get('probe')}"]
    # what is in effect, then the configured value when it differs: control off leaves it for resume-control
    later = lambda now, conf: f" (configured {conf}, applied when control is on)" if conf != now else ""
    if s.get("memory"):
        m = s["memory"]
        gib = lambda v: "off" if v is None else f"{v:g} GiB"
        hard = gib(m["hard_limit_gib"])
        lines.insert(2, f"agent memory {m['agents_gib']} GiB  budget {gib(m['budget_gib'])}  rung {m['rung']}  "
                        f"trim {'on' if m['trim'] else 'off'}  pause {'on' if m['pause'] else 'off'}  "
                        f"hard limit {hard}{later(hard, gib(m.get('hard_limit_configured_gib', m['hard_limit_gib'])))}"
                        f"  trimmed {m['trimmed_gib']} GiB"
                        + (f"  paused {', '.join(m['paused'])}" if m["paused"] else ""))
        # under the memory line: the commit reserve and the fall alarm (a daemon from before them has neither)
        below = [reserve_line(m, later)] if "reserve_configured_gib" in m else []
        if s.get("commit_fall"):
            f, alarm = s["commit_fall"], s["commit_fall"].get("alarm")
            below.append(f"commit fall {'-' if f.get('gib_per_min') is None else str(f['gib_per_min']) + ' GiB/min'}"
                         "  fall alarm " + ("off" if alarm is None else "FIRING" if alarm == "firing" else
                                            f"HELD, fired {f.get('fired_s_ago')} s ago" + (
                                                "" if f.get("quiet_s") is None else
                                                f", falling slower for {f['quiet_s']} s")))
        lines[3:3] = below
    if s.get("desktop_process_limit"):
        d = s["desktop_process_limit"]
        n = lambda v: "off" if v is None else str(v)
        lines.insert(1, f"desktop process limit {n(d['limit'])}{later(n(d['limit']), n(d['configured']))}  "
                        f"on {d['jobs']} of {d['desktop_jobs']} desktop jobs")
    if s.get("agent_priority"):
        a = s["agent_priority"]
        lines.insert(1, f"agent I/O priority {a['io']}{later(a['io'], a.get('io_configured', a['io']))}  "
                        f"memory priority {a['memory']}{later(a['memory'], a.get('memory_configured', a['memory']))}  "
                        f"set on {a['set']} processes{'  refused ' + str(a['refused']) if a['refused'] else ''}")
    if s.get("disk"):  # a daemon from before guardian-policy/7 has no disk rule
        lines.append(disk_line(s["disk"]))
    if s.get("fg_events") or s.get("bg_app_demote"):
        fe = s.get("fg_events") or {}
        bd = s.get("bg_app_demote") or {}
        parts = []
        if fe:
            parts.append(
                f"fg_events {fe.get('mode', '?')} total={fe.get('events_total', 0)} "
                f"restores={fe.get('restore_triggers', 0)} voice={fe.get('voice_triggers', 0)} "
                f"shell={fe.get('shell_triggers', 0)} tick_wakes={fe.get('tick_wakes', 0)}"
            )
        if bd:
            apps = ",".join(f"{k}:{v}" for k, v in sorted((bd.get("by_app") or {}).items())) or "-"
            parts.append(f"bg_app_demote demoted={bd.get('demoted_pids', 0)} ({apps})")
        lines.append("  ".join(parts))
    for p in s["providers"]:
        lines.append(f"  provider {p['name']:<8} {'PAUSED' if p['paused'] else 'running':<8} {p['cores']} cores")
    for x in s["sessions"]:
        cap = "-" if x["cap_cores"] is None else f"{x['cap_cores']:.2f}"
        lines.append(f"  session {x['key']:<24} {x['cls']:<6} {'PAUSED' if x['paused'] else '':<6} "
                     f"use {x['usage']:.2f} cap {cap} runs {x['runs']}{'  desktop job' if x.get('desktop') else ''}"
                     + (f"  exempt {x['exempt_left_s'] // 60} min left" if x.get("exempt_left_s") is not None else ""))
    for r in s["runs"]:
        lines.append(f"  {r['state']:<8} {r['run_id']} {r['session']:<24} pid {r['pid']} {r['label']!r} ({r['coverage']})")
    for q in s["queue"]:
        est = f", about {q['est_s']} s ({q['est_s_source']})" if q.get("est_s") is not None else ""
        lines.append(f"  queued {q['run_id']} {q['session']} {q['label']!r}{est}: {q['reason']}")
    for a in s["apps"]:
        lines.append(f"  app {a.get('name')}: {a.get('cores')} cores, {a.get('coverage')}")
    o = s.get("outside")
    if o and "error" in o:
        lines.append(f"outside Guardian: {o['error']}")
    elif o:
        lines.append(f"outside Guardian {o['cores']} cores in {o['processes']} processes: "
                     + ", ".join(f"{t['name']} {t['cores']}" for t in o["top"])
                     + (f"  (machine {o['machine_cores']}, in no process {o['unattributed_cores']})"
                        if o.get("machine_cores") is not None else ""))
    for key, c in sorted((s.get("census") or {}).items(), key=lambda kv: -kv[1]["n"]):
        p = c.get("parent")
        lines.append(f"census {key}: {c['n']} processes, " + ", ".join(f"{k} {x}" for x, k in c["top"])
                     + (f"; {p[1] + ' ' if p[1] else ''}pid {p[0]} started {p[2]} of them" if p else ""))
    return "\n".join(lines)


def reserve_line(m, later):
    """The commit reserve: in effect (configured), the spare, the band and the jobs it holds."""
    gib = lambda v: "off" if v is None else f"{v:g} GiB"
    now, conf = gib(m["reserve_gib"]), gib(m["reserve_configured_gib"])
    line = f"commit reserve {now}{later(now, conf)}"
    if m["reserve_gib"] is None:
        return line + (f"  lifts pending {', '.join(m['pending_lifts'])}" if m.get("pending_lifts") else "")
    limited = sum(1 for j in m.get("job_limits", {}).values() if j.get("limit_gib") is not None)
    engage = m.get("reserve_engage_gib")
    band = ("held all the time" if engage is None else
            f"{'ENGAGED' if m.get('reserve_engaged') else 'not engaged'} (engages under {engage:g} GiB of spare, "
            f"lifts at {m['reserve_lift_gib']:g})")
    return (line + f"  spare {'-' if m['spare_gib'] is None else str(m['spare_gib']) + ' GiB'}  {band}"
            + (f"  {limited} jobs limited" if m.get("reserve_engaged") or engage is None else "")
            + (f"  session floor {m['session_floor_gib']:g} GiB" if m.get("session_floor_gib") else "")
            + (f"  held at their commit: {', '.join(m['reserve_clamped'])}" if m["reserve_clamped"] else "")
            + (f"  lifts pending {', '.join(m['pending_lifts'])}" if m.get("pending_lifts") else ""))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--instance", default="main")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--format", dest="bp_format", choices=("raw", "hook", "mcp"), default="raw")
    ap.add_argument("--max-workers", type=int, default=None)
    ap.add_argument("verb")
    ap.add_argument("args", nargs="*")
    a = ap.parse_args(argv)
    v, x = a.verb, a.args
    if v == "backpressure":
        from guardian.backpressure_protocol import (
            format_hook_advisory,
            format_mcp_resource,
            translate_backpressure,
        )
        rclass = x[0] if x else None
        params = {}
        if rclass:
            params["rclass"] = rclass
        if a.max_workers is not None:
            params["max_workers"] = str(max(1, int(a.max_workers)))
        qs = ("?" + urllib.parse.urlencode(params)) if params else ""
        home = home_dir(a.instance)
        port = json.loads((home / "daemon.json").read_text(encoding="utf-8"))["port"]
        token = (home / "http-token").read_text(encoding="ascii").strip()
        headers = {"X-Guardian-Token": token, "Content-Type": "application/json"}
        payload = None
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/backpressure{qs}", headers=headers)
            with urllib.request.urlopen(req, timeout=5) as r:
                payload = json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise SystemExit(f"guardctl: /api/backpressure answered {e.code}: {e.reason}")
        if payload is not None:
            if a.bp_format == "raw" and a.json:
                print(json.dumps(payload, indent=2))
                return 0
            from guardian.backpressure_protocol import BackpressureSignal
            sig = BackpressureSignal(
                pressure_channel=payload.get("pressure_channel", "stale"),
                headroom=float(payload.get("headroom", 0.0)),
                recommended_workers=int(payload.get("recommended_workers", 0)),
                abs_active=bool(payload.get("abs_active", False)),
                backoff_hint=dict(payload.get("backoff_hint") or {"strategy": "hold", "wait_s": 10.0}),
                do_not_retry_reason=payload.get("do_not_retry_reason"),
            )
        else:
            # Pre-upgrade live daemon (HTTP 404 on /api/backpressure): fall back cleanly to /api/state.
            s = call(a.instance, "/api/state")
            sig = translate_backpressure(daemon_state=s, rclass=rclass, max_workers=a.max_workers or 6)
        if a.bp_format == "hook":
            print(json.dumps(format_hook_advisory(sig), indent=2 if a.json else None))
        elif a.bp_format == "mcp":
            print(json.dumps(format_mcp_resource(sig), indent=2 if a.json else None))
        elif a.json:
            print(sig.to_json(compact=False, include_meta=True))
        else:
            adv = format_hook_advisory(sig)
            bh = sig.backoff_hint
            print(f"decision={adv['decision']} channel={sig.pressure_channel} "
                  f"headroom={sig.headroom:.4f} workers={sig.recommended_workers} "
                  f"abs={sig.abs_active} backoff={bh['strategy']}({bh['wait_s']}s) "
                  f"reason={adv['reason']}")
        return 0
    if v == "changes":
        from guardian.overview import changes
        if x or a.instance != "main":
            ap.error("changes supports the main instance only and takes no arguments")
        print(json.dumps(changes(home_dir(),call("main","/api/state")),indent=2))
        return 0
    if v == "overview":
        from guardian.overview import overview
        print(json.dumps(overview(home_dir(a.instance)), indent=2))
        return 0
    if v == "agy-output":
        if x:
            ap.error("agy-output takes no arguments")
        from guardian.agy_output import audit
        result = audit(Path.home(), sys.executable)
        if a.json:
            print(json.dumps(result, indent=2))
        else:
            print("Antigravity output hook {hook}, {logs} Guardian logs ({stream_bytes} bytes), "
                  "{errors} scan errors".format(**result))
            print("Task logs >=2 MiB modified within 180s (activity not confirmed):",
                  len(result["recent_large"]))
            for row in result["recent_large"]:
                print(f"  {row['bytes']:>12}  {row['path']}")
        return 0
    routes = {
        "pause": lambda: ("/api/session", {"key": x[0], "paused": True}),
        "resume": lambda: ("/api/session", {"key": x[0], "paused": False}),
        "class": lambda: ("/api/session", {"key": x[0], "cls": x[1],
                                           **({"minutes": float(x[2])} if len(x) > 2 else {})}),
        "pause-provider": lambda: ("/api/provider", {"name": x[0], "paused": True}),
        "resume-provider": lambda: ("/api/provider", {"name": x[0], "paused": False}),
        "cap": lambda: ("/api/cap", {"cap": float(x[0])}),
        "world": lambda: ("/api/world", {"cpus": int(x[0])}),
        "hold": lambda: ("/api/hold", {"on": x[0] == "on"}),
        "inject": lambda: ("/api/inject", {"level": x[0], "seconds": int(x[1]) if len(x) > 1 else 30}),
        "priority": lambda: ("/api/pool_priority", {"priority": x[0]}),
        "io-priority": lambda: ("/api/agent_priority", {"io": x[0]}),
        "memory-priority": lambda: ("/api/agent_priority", {"memory": x[0]}),
        "allocator": lambda: ("/api/allocator", {"on": x[0] == "on"}),
        "desktop": lambda: ("/api/desktop", {"on": x[0] == "on"}),
        "cancel": lambda: ("/api/cancel", {"run_id": x[0]}),
        "adopt": lambda: ("/api/adopt", {"pid": int(x[0]), "provider": x[1], "session": x[2] if len(x) > 2 else None}),
        "queue-order": lambda: ("/api/queue_order", {"order": x[0]}),
        "memory-budget": lambda: ("/api/memory", {"budget_gib": None if x[0] == "off" else float(x[0])}),
        "memory-trim": lambda: ("/api/memory", {"trim": x[0] == "on"}),
        "memory-pause": lambda: ("/api/memory", {"pause": x[0] == "on"}),
        "memory-limit": lambda: ("/api/memory", {"hard_limit_gib": None if x[0] == "off" else float(x[0])}),
        "memory-reserve": lambda: ("/api/memory", {"reserve_gib": None if x[0] == "off" else float(x[0])}),
        "memory-reserve-engage": lambda: ("/api/memory", {"reserve_engage_gib": None if x[0] == "always"
                                                          else float(x[0])}),
        "memory-session-floor": lambda: ("/api/memory", {"session_floor_gib": None if x[0] == "off"
                                                         else float(x[0])}),
        "rollback": lambda: ("/api/rollback", {}),
        "resume-control": lambda: ("/api/resume_control", {}),
        "shutdown": lambda: ("/api/shutdown", {}),
    }
    if v == "dashboard":
        import webbrowser
        home = home_dir(a.instance)
        port = json.loads((home / "daemon.json").read_text(encoding="utf-8"))["port"]
        token = (home / "http-token").read_text(encoding="ascii").strip()
        url = f"http://127.0.0.1:{port}/?token={urllib.parse.quote(token, safe='')}"
        webbrowser.open(url)
        print(f"opened http://127.0.0.1:{port}/")
        return 0
    if v == "status":
        s = call(a.instance, "/api/state")
        if "disk_episode" not in s and s.get("disk"):
            home = home_dir(a.instance)
            try:
                started = json.loads((home / "daemon.json").read_text(encoding="utf-8"))["started"]
                episode = read_current(home / "disk-episodes.sqlite3", since=started)
            except (OSError, ValueError, sqlite3.Error, KeyError) as exc:
                print(f"guardctl: disk episode history unavailable: {exc}", file=sys.stderr)
                episode = None
            s = display(s, episode)
        print(json.dumps(s, indent=1, default=str) if a.json else summary(s))
        return 0
    if v not in routes:
        ap.error(f"unknown verb {v}")
    try:
        route = routes[v]()
    except (IndexError, ValueError):  # a word where a number goes, or no argument at all
        ap.error(f"bad or missing argument for {v}: {' '.join(x) or 'none given'}")
    print(json.dumps(call(a.instance, *route)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
