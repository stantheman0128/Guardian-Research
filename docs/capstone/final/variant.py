"""改良版的啟動檔。額外採用固定時槽訊號，舊實驗未使用此保護。

  1. 沒人在等，就不限核心。原本處理器用到 85% 就把 AI 限核，不管一般程式有沒有變慢。
     改成：探測程式連續兩次都說「很擠」（分數低於 0.25）才限；恢復後每次放寬五成。
  2. 記憶體那條線用實測的位置（MEM_LINE 毫秒），原本是 2 毫秒。
  3. 記憶體通道擠的時候，少給幾顆核心，不再一停一停。
     bench.py 量到：搬記憶體的工作只給 2 顆核心還有八成以上的產量，一停一停只剩五成，一般程式還比較慢。
     （RAM 快用完時的暫停是保命用的，照舊保留。）
  開關放在示範的共用記憶體（heavy.NEW），0 是原本的規則，7 是改良版。也可以只開一部分來比：
     1 只開第一條（處理器），6 只開第二、三條（記憶體）。
"""
import sys
import threading
import time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / "docs" / "capstone" / "showtime")]
from guardian import daemon, daemon_mr, winjob as wj                      # noqa: E402
from heavy import NEW, board                                # noqa: E402

MEM_LINE, OLD_LINE, B = 6.0, 2.0, board()
RESERVE = 6                                                 # 示範這份的記憶體預留（GiB），四種模式都一樣；正式版是 12，見 policy.json
old_step, old_update = daemon_mr.CPUHeadroomGovernor.step, daemon_mr.MRMixin._mr_update_cpu_headroom


def step(self, now, busy, pool_cores, h_cpu, *, quiet_pct=None, **kw):
    if not B[NEW] & 1 or busy is None or kw.get("voice_active"):
        self.waits = 0
        return old_step(self, now, busy, pool_cores, h_cpu, quiet_pct=quiet_pct, **kw)
    probe_state = getattr(self, "probe_state", "unknown")
    if probe_state in ("unknown", "repeat"):
        self.waits = 0 if probe_state == "unknown" else getattr(self, "waits", 0)
        if probe_state == "unknown" and busy >= .85:
            return old_step(self, now, busy, pool_cores, h_cpu, quiet_pct=quiet_pct, **kw)
        quiet = max(.05, quiet_pct / 100 * self.world) if quiet_pct is not None else None
        return min((x for x in (self.pool_cap_cores, quiet) if x is not None), default=None), None
    # Six slots = 100 ms of unmet demand. Experimental guard, not a calibrated UX threshold.
    stalled = probe_state == "loss" and busy >= .65
    self.waits = getattr(self, "waits", 0) + 1 if (h_cpu < 0.25 or stalled) and busy >= 0.65 else 0
    if self.waits >= 2:                                      # 真的有人連續在等，才用原本的限核規則
        if stalled:
            kw.update(level="severe" if kw.get("kind") == "probe" and kw.get("level") == "severe" else "degraded", kind="probe")
        return old_step(self, now, busy, pool_cores, h_cpu, quiet_pct=quiet_pct, **kw)
    said, before = None, self.pool_cap_cores
    if before is not None and h_cpu >= 0.45 and not stalled:
        nxt = max(before + 1.0, before * 1.5)
        self.pool_cap_cores = None if nxt >= 0.92 * self.world else round(nxt, 2)
        said = {"before": before, "requested": self.pool_cap_cores, "reason": f"no one is waiting (h_cpu={h_cpu:.2f}, busy={busy:.2f})"}
    quiet = max(0.05, quiet_pct / 100 * self.world) if quiet_pct is not None else None
    caps = [x for x in (self.pool_cap_cores, quiet) if x is not None]
    return (min(caps) if caps else None), said


class Cores:
    """記憶體擠就少給核心，好了再慢慢放回去"""
    MIN, STEP, CUT = 2, 2, 0.6

    def __init__(self):
        self.now = self.owner = None                         # now 是目前只給幾顆；None 是不限

    def put(self, n):
        n = None if n is None or n >= wj.NCPU else max(self.MIN, int(n))
        if n != self.now:
            wj.set_job_affinity(self.owner.root, None if n is None else ((1 << n) - 1) << (wj.NCPU - n))
            self.owner.log(f"cores for agents: {self.now or wj.NCPU} -> {n or wj.NCPU}")
            self.now = n

    def tick(self, owner, h_mem):
        self.owner = owner
        if h_mem < 0.25 and owner.pool_cores >= 0.5:
            self.put((self.now or min(wj.NCPU, max(4, owner.pool_cores))) * self.CUT)
        elif self.now and h_mem >= 0.5:
            self.put(self.now + self.STEP)

    def watch(self):                                         # 關掉控制或切回原本的規則，馬上把核心還回去
        while True:
            time.sleep(0.1)
            if self.now and (not B[NEW] & 6 or not self.owner.control):
                self.put(None)


cores = Cores()


def classify(p, age, valid, previous):
    if not p or not 0 <= age <= valid or p.get("unknown_s", 0) > 0:
        return "unknown"
    if p.get("t") == previous:
        return "repeat"
    return "loss" if p.get("skipped", 0) + p.get("dropped", 0) >= 6 else "normal"


def update(self, now, busy, mr_dec, *a, **kw):
    if getattr(self, "_rules", None) != B[NEW]:
        self._rules = B[NEW]
        if getattr(self, "_mr_cpu_gov", None) is not None:
            self._mr_cpu_gov.waits = 0
        self.log("rules: " + {0: "original", 1: "improved cpu only", 6: "improved memory only", 7: "improved"}.get(B[NEW], "?"))
    c = self._mr_ctrl.c
    c.commit_target_gib = RESERVE
    c.mem_touch_budget_ms = MEM_LINE if B[NEW] & 6 else OLD_LINE
    c.mem_breach_min_samples = 10 ** 9 if B[NEW] & 6 else 2      # 只關掉「通道擠」的停頓，RAM 不夠的那種不受影響
    p = self.probe_last or {}
    state = classify(p, now - self.probe_t, self.cfg["observation"]["sensor_valid_seconds"],
                     getattr(self, "_prev_probe_t", None))
    self._prev_probe_t = p.get("t")
    if getattr(self, "_mr_cpu_gov", None) is None:
        self._mr_cpu_gov = daemon_mr.CPUHeadroomGovernor(self.world, machine_cpus=wj.NCPU)
    self._mr_cpu_gov.probe_state = state
    if B[NEW] & 6 and state in ("normal", "loss") and p.get("mem_touch_p95_ms") is not None:
        ms = p["mem_touch_p95_ms"]
        cores.tick(self, 1 - min(1.0, max(0.0, (ms - 1.4) / (MEM_LINE - 1.4))))    # 只看通道擠不擠；剩餘空間不夠時，少給核心沒有用
    return old_update(self, now, busy, mr_dec, *a, **kw)


daemon_mr.CPUHeadroomGovernor.step, daemon_mr.MRMixin._mr_update_cpu_headroom = step, update
if __name__ == "__main__":
    threading.Thread(target=cores.watch, daemon=True).start()
    raise SystemExit(daemon.main())
