#!/usr/bin/env python3
"""現場示範：一個真的 Claude Code 派出四個子代理，同時編譯、找字、備份、建資料庫，再切換 Guardian 開或關。

  python demo.py               開 Guardian（另外一份，不碰正式那份）、開 Claude、開示範頁
  python demo.py --hidden --auto-exit --pretend-here    背景自動對照一次，印出結果就結束（測試用）
關掉這個視窗或按 Ctrl+C，Claude 和這份 Guardian 會一起結束。
"""
import argparse
import ctypes
import json
import os
import statistics as st
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "guardian" / "winjob.py").exists())
sys.path[:0] = [str(ROOT), str(HERE)]
from guardian import sensors                                             # noqa: E402
from guardian.client import home_dir, ping, run                          # noqa: E402
from heavy import ALIVE, DONE, HANDS, HOME, KINDS, LOW, NEW, RUN, STOP, board       # noqa: E402

INSTANCE, GPORT, PORT, QUIET = "showtime", 8771, 8797, 0x08000000
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
CMD = f"python -I {(HERE / 'heavy.py').as_posix()}"
# 只能一行：claude 是 .cmd，換行後面的字會被切掉
PROMPT = ("這是現場示範，請照做，不要問我問題。請在同一則訊息裡，用 Agent 工具一次派出 4 個子代理，subagent_type 都用 general-purpose，model 都用 haiku。"
          "四個子代理各負責一種工作，名稱分別是 build、search、backup、db。給每個子代理的指示都是下面這段，只把【名稱】換成它的工作："
          "「用 Bash 執行這個指令： {cmd} 【名稱】 。timeout 設 600000，不要放背景，不要改指令。做完後用一句話說花了幾秒、比上一次快還是慢，然後再執行一次同樣的指令，總共執行 {n} 次。"
          "不要做別的事，不要讀寫檔案，不要用 skill，不要再派子代理。」派出去之後就等它們，四個都做完，再用三句話總結哪一種最花時間。")


def api(path, body=None):
    token = (home_dir(INSTANCE) / "http-token").read_text(encoding="ascii").strip()
    req = urllib.request.Request(f"http://127.0.0.1:{GPORT}{path}", data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Guardian-Token": token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def cpu_times():
    v = [ctypes.c_uint64() for _ in range(3)]
    ctypes.windll.kernel32.GetSystemTimes(*map(ctypes.byref, v))
    return v[0].value, v[1].value + v[2].value                          # 閒著的時間、全部的時間


def start_guardian(pulse):
    if ping(INSTANCE):
        raise SystemExit("示範已經開著了，先關掉原本那個視窗")
    HOME.mkdir(parents=True, exist_ok=True)
    log = open(HOME / "guardian.log", "w", encoding="utf-8")
    subprocess.Popen([sys.executable, "-I", str(HERE.parent / "final" / "variant.py"), "--instance", INSTANCE, "--port", str(GPORT),
                      "--policy-engine", "mr_headway", "--abs", pulse, "--mem-probe-mib", "256", "--desktop", "off", "--no-apps", "--policy", str(HERE.parent / "final" / "policy.json")],
                     stdout=log, stderr=log, creationflags=QUIET)
    end = time.time() + 30
    while not ping(INSTANCE):
        if time.time() > end:
            raise SystemExit(f"Guardian 沒有啟動，看 {log.name}")
        time.sleep(0.2)


MODES = ("off", "low", "on", "new")             # 不控制、只調低順位、原本的演算法、改良版
RULES = {"new": 7, "cpu": 1, "mem": 6}            # 改良版的三條規則：1 處理器、6 記憶體那兩條；cpu、mem 只在自動測試時用


def frames(gaps, t):
    """t 之前那一秒的畫面：幾格、停最久多少毫秒、總共停了多少毫秒（只算 50 毫秒以上的）。沒開畫面就是 None。"""
    a, b = 1000 * (t - 1), 1000 * t
    near = [(end, ms) for end, ms in gaps if end > a and end - ms < b]
    if not near:
        return {"fps": None, "worst": 0, "stuck": 0}
    return {"fps": sum(a < end <= b for end, _ in near), "worst": max(ms for _, ms in near),
            "stuck": round(sum(min(end, b) - max(end - ms, a) for end, ms in near if ms > 50))}


def summary(rows):
    """只算「四個子代理都在做、我在用電腦、離上次切換超過 3 秒」的那些秒。"""
    out, part = {}, {}
    for name in MODES:
        r = [x for x in rows if x["mode"] == name and x["ok"]]
        seen = [x for x in r if x["fps"] is not None]
        valid = [x for x in r if x.get("slot_count") and not x.get("unknown_s")]
        slots = sum(x["slot_count"] for x in valid)
        part[name] = [st.mean(x["each"][k] for x in r) for k in range(len(KINDS))] if r else None
        out[name] = {"n": len(r)} if not r else {
            "n": len(r), "stuck": round(st.mean(min(100, x["stuck"] / 10) for x in seen), 1) if seen else None,
            "worst": round(st.median(x["worst"] for x in seen)) if seen else None, "cpu": round(st.mean(x["cpu"] for x in r)),
            "wait": round(st.median(x["wait"] for x in r), 1), "drop": round(st.mean(x["drop"] for x in r), 1),
            "loss": round(100 * (1 - sum(x["on_time"] for x in valid) / slots), 1) if slots else None,
            "observed_slots": slots, "unknown_s": sum(x.get("unknown_s") or 0 for x in rows if x["mode"] == name),
            "disk": round(max(x["disk"] for x in r)), "cores": round(st.mean(x["cores"] for x in r), 1),
            "work": round(st.mean(x["work"] for x in r), 1)}
    for name in MODES[1:]:                            # 四種工作各自跟「不控制」比，再平均，才不會被某一種帶著走
        if part["off"] and part[name]:
            out[name]["kept"] = round(100 * st.mean(a / b for a, b in zip(part[name], part["off"]) if b))
            out[name]["kept_each"] = {k: round(100 * a / b) if b else None for k, a, b in zip(KINDS, part[name], part["off"])}
    return out


class Show:
    def __init__(self, a):
        self.b, self.rows, self.lock = board(), deque(maxlen=1800), threading.Lock()
        for i in range(RUN, RUN + len(KINDS)):
            self.b[i] = 0
        self.mode, self.pulse, self.segs = "off", a.pulse, a.segs
        self.b[STOP], self.b[ALIVE], self.b[LOW], self.b[NEW], self.switched = 0, int(time.time()), 0, 0, 0.0
        self.auto, self.stop, self.chrome, self.t0, self.claude, self.gaps = None, threading.Event(), None, time.time(), "還沒開始", deque(maxlen=4000)
        api("/api/rollback", {})                      # 先從「關」開始，看得到原本有多擠
        threading.Thread(target=self.watch, daemon=True).start()
        threading.Thread(target=self.agent, args=(a,), daemon=True).start()

    def agent(self, a):
        argv = ["claude"] + (["-p"] if a.hidden else []) + [PROMPT.format(n=a.rounds, cmd=CMD), "--model", a.model,
                                                            "--allowedTools", "Agent", *(f"Bash({CMD} {k})" for k in KINDS)]
        os.chdir(ROOT)
        os.environ.pop("ANTHROPIC_API_KEY", None)     # 有些終端機帶著一把失效的 key，拿掉才會用平常登入的訂閱
        self.claude = "開著"
        try:
            code = run(argv, "claude", "demo", "normal", 0.5, not a.hidden, INSTANCE, extra_env={"GUARDIAN_SHIM": "off"})
        except (OSError, SystemExit, RuntimeError) as e:
            code = e
        self.claude = f"結束了（{code}）"

    def watch(self):
        seen, prev, tight = None, None, 0
        while not self.stop.wait(0.2):
            now = time.time()
            self.b[ALIVE] = int(now)
            try:
                s = api("/api/state")
            except OSError:
                continue
            p = (s.get("experience") or {}).get("probe") or {}
            if p.get("t") == seen or "mem_touch_p95_ms" not in p:
                continue
            done, cpu = [sum(self.b[DONE + k * HANDS:DONE + (k + 1) * HANDS]) for k in range(len(KINDS))], cpu_times()
            seen, last, prev = p["t"], prev, (now, done, cpu)
            if last is None:
                continue
            dt, busy = max(0.1, now - last[0]), [bool(self.b[RUN + k]) for k in range(len(KINDS))]
            mine, age, d = [x for x in s["sessions"] if x["key"] == "claude/demo"], sensors.last_input_age_s(), s.get("disk") or {}
            here, each = age is not None and age <= 1.5, [round((x - y) / dt, 1) for x, y in zip(done, last[1])]
            tight = tight + 1 if (s.get("commit_headroom_gib") or 99) < 6 else 0
            if tight >= 3 and not self.b[STOP]:              # 連續三秒都太少才停，避免別的程式一下子的尖峰
                print("電腦能再給的記憶體不到 6 GiB，示範先停工，請關掉一些程式再開", flush=True)
                self.b[STOP] = 1
            row = {"t": round(now, 2), "fps": None, "worst": 0, "stuck": 0, "on": bool(s["control"]), "mode": {v: k for k, v in RULES.items()}.get(self.b[NEW], "on") if s["control"] else "low" if self.b[LOW] else "off", "here": here, "busy": busy,
                   "ok": all(busy) and here and now - self.switched > 3.0, "wait": p["mem_touch_p95_ms"], "drop": p.get("drop_pct", 0),
                   "cpu": round(100 * (1 - (cpu[0] - last[2][0]) / max(1, cpu[1] - last[2][1]))), "each": each, "work": round(sum(each), 1),
                   "disk": max((d.get("window") or {}).get("read_ms") or 0, (d.get("window") or {}).get("write_ms") or 0), "cores": mine[0]["usage"] if mine else 0.0,
                   "score": {k: v for k, v in ((s.get("mr_headway") or {}).get("scores") or {}).items() if k.startswith("h_")}}
            row.update({k: p.get(k) for k in ("frames", "dropped", "slot_count", "slot_span_s",
                                              "skipped", "on_time", "loss_pct", "unknown_s", "lag_max_ms")})
            row["probe_t"] = p["t"]
            if row["unknown_s"] or abs(now - p["t"]) > 5:
                row["ok"] = False
            with self.lock:
                self.rows.append(row)
                for r in list(self.rows)[-5:]:        # 卡住的時候，畫面的紀錄會晚幾秒才送到，所以回頭補算
                    r.update(frames(list(self.gaps), r["t"]))

    def switch(self, mode):
        """off＝不控制；low＝只把四種工作的處理器順位調低，其他不管；on＝Guardian 整套"""
        if mode != self.mode:
            self.b[NEW] = RULES.get(mode, 0)
            if (mode not in ("off", "low")) != bool(api("/api/state")["control"]):
                api("/api/resume_control" if mode not in ("off", "low") else "/api/rollback", {})
            self.b[LOW], self.mode, self.switched = int(mode == "low"), mode, time.time()

    def compare(self, each=8, rounds=None):
        rounds = rounds or self.segs
        """四種輪流，每一輪換不同的先後順序。每一段湊滿 each 秒有效的時間才換，最多等 40 秒。"""
        t0, order = time.time(), [MODES[(i + r) % len(MODES)] for r in range(rounds) for i in range(len(MODES))]
        for k, mode in enumerate(order):
            self.switch(mode)
            start = time.time()
            while not self.stop.wait(0.5):
                with self.lock:
                    good = sum(1 for r in self.rows if r["t"] > start and r["mode"] == mode and r["ok"])
                self.auto = {"part": k + 1, "of": len(order), "mode": mode, "good": good, "need": each}
                if good >= each or time.time() - start > 40:
                    break
        time.sleep(1.5)
        with self.lock:
            rows = [r for r in self.rows if r["t"] > t0]
        out = {"when": time.strftime("%Y-%m-%d %H:%M:%S"), "pulse": self.pulse, "summary": summary(rows), "rows": rows}
        (HOME / f"compare-{time.strftime('%m%d-%H%M%S')}.json").write_text(json.dumps(out), encoding="utf-8")
        self.auto = None
        return out["summary"]

    def state(self):
        try:
            lines = [json.loads(x) for x in (HOME / "batches.jsonl").read_text(encoding="utf-8").splitlines()[-60:]]
        except OSError:
            lines = []
        with self.lock:
            rows = list(self.rows)
        return {"rows": rows[-90:], "summary": summary(rows), "auto": self.auto, "claude": self.claude,
                "agents": [{"name": n, "busy": bool(self.b[RUN + k]), "rate": rows[-1]["each"][k] if rows else 0,
                            "batches": sum(x["kind"] == kind and x["start"] > self.t0 for x in lines)} for k, (kind, n) in enumerate(KINDS.items())]}

    def close(self):
        self.stop.set()
        if self.chrome:
            self.chrome.terminate()
        self.b[STOP] = 1
        try:
            for r in api("/api/state").get("runs", []):
                api("/api/cancel", {"run_id": r["run_id"]})
            time.sleep(2)
            api("/api/shutdown", {})
            end = time.time() + 15
            while ping(INSTANCE) and time.time() < end:
                time.sleep(0.3)
        except (OSError, KeyError, ValueError) as e:
            print(f"收尾時有一步沒成功：{e}")
        for f in (*HOME.glob("db-*.sqlite*"), *HOME.glob("backup-*.bin")):    # 工作被中斷時留下的暫存檔
            try:
                f.unlink()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", action="store_true")
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--model", default="haiku")
    ap.add_argument("--pulse", choices=("off", "io", "full"), default="io", help="每 0.1 秒停一下這招：off 不用、io 只用在磁碟、full 記憶體和磁碟都用")
    ap.add_argument("--pretend-here", action="store_true", help="每秒送一次「移動 0 格」的滑鼠訊號，當作我在用電腦")
    ap.add_argument("--auto-exit", action="store_true", help="自動對照一次，印出結果就結束")
    ap.add_argument("--segs", type=int, default=3, help="自動對照時每種方法輪幾次")
    ap.add_argument("--modes", help="自動對照要輪哪幾種，例如 off,on,cpu,mem,new")
    a = ap.parse_args()
    if a.modes:
        global MODES
        MODES = tuple(a.modes.split(","))
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8", errors="replace")
    start_guardian(a.pulse)
    show = Show(a)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle(self):
            try:
                super().handle()
            except ConnectionError:                          # 關掉網頁分頁時會斷線，不用印一大串錯誤
                pass

        def reply(self, body, kind="application/json"):
            self.send_response(200)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def ok(self):
            return self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}") or self.send_error(403)

        def do_GET(self):
            if self.ok():
                if self.path == "/state":
                    return self.reply(json.dumps(show.state()).encode())
                if self.path == "/feel.js":
                    return self.reply((HERE.parent / "agent_demo" / "feel.js").read_bytes(), "text/javascript")
                if self.path in ("/", "/?auto", "/?look"):   # auto：球自己動；look：只看數字，不量畫面
                    return self.reply((HERE / "page.html").read_bytes(), "text/html")
                self.send_error(404)

        def do_POST(self):
            if not self.ok() or self.headers.get("X-Demo") != "1":   # 別的網站送不進這個標頭
                return self.send_error(403)
            if self.path == "/gaps":
                show.gaps.extend(json.loads(self.rfile.read(min(65536, int(self.headers.get("Content-Length") or 0)))))
                return self.reply(b"{}")
            if self.path[1:] in MODES and not show.auto:
                show.switch(self.path[1:])
            elif self.path == "/compare" and not show.auto:
                show.auto = {"part": 0, "of": len(MODES) * show.segs, "mode": "off", "good": 0, "need": 8}
                threading.Thread(target=show.compare, daemon=True).start()
            else:
                return self.send_error(409)
            self.reply(b"{}")

    if a.pretend_here:
        def nudge():
            while not show.stop.wait(1.0):
                ctypes.windll.user32.mouse_event(1, 0, 0, 0, 0)
        threading.Thread(target=nudge, daemon=True).start()

    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    srv.daemon_threads = True
    try:
        print(f"示範開好了：http://127.0.0.1:{PORT}/\n要結束就在這裡按 Ctrl+C。", flush=True)
        if a.auto_exit:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            show.chrome = subprocess.Popen([CHROME, f"--user-data-dir={Path(tempfile.gettempdir()) / 'showtime-chrome'}", "--no-first-run", "--headless=new",
                                            "--window-size=1280,1500", f"http://127.0.0.1:{PORT}/?auto"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            end = time.time() + 90
            while not all(show.b[RUN + k] for k in range(len(KINDS))):
                if time.time() > end or show.claude.startswith("結束"):
                    raise SystemExit(f"四個子代理沒有都開始工作：{show.claude}，{[bool(show.b[RUN + k]) for k in range(len(KINDS))]}")
                time.sleep(0.5)
            print(f"{time.time() - show.t0:.0f} 秒後四個子代理都在做了", flush=True)
            print(json.dumps(show.compare(), ensure_ascii=False), flush=True)
        else:
            webbrowser.open(f"http://127.0.0.1:{PORT}/")
            srv.serve_forever()
    except (KeyboardInterrupt, SystemExit) as e:
        print(e)
    finally:
        print("正在關掉 Claude 和這份 Guardian…", flush=True)
        show.close()
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
