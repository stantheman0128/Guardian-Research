"""Exercise the actual probe loop without live pacing or Windows state changes."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

def sample(stall, at=10, count=1):
    spec = importlib.util.spec_from_file_location("slot_fixture", Path(__file__).resolve().parents[1]/"guardian/probe.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    clock = SimpleNamespace(s=0., n=0)
    def perf():
        clock.s += 1.e-6
        return clock.s
    def sleep(s):
        clock.n += 1
        clock.s += s + (stall if clock.n == at else 0.)
        assert clock.n < 200
    rows = []
    def emit(line, **kwargs):
        rows.append(json.loads(line))
        if len(rows) == count:
            raise OSError("fixture complete")
    m.sys = SimpleNamespace(argv=['probe.py'])
    m.time = SimpleNamespace(sleep=sleep, perf_counter=perf, time=lambda: clock.s)
    m.print = emit
    m.main()
    for q in rows:
        assert q["on_time"] + q["skipped"] + q["dropped"] == q["slot_count"]
        assert q["frames"] + q["skipped"] == q["slot_count"]
        assert q["loss_pct"] == round(100*(q["skipped"]+q["dropped"])/q["slot_count"],3)
    return rows

def test_one_stall_not_double_counted():
    for seconds, missed in [(0.,0),(.0156,0),(.0157,1),(.1,6),(.5,30)]:
        q, = sample(seconds)
        assert q["slot_count"] == 60
        assert q["on_time"] == 60 - missed
        assert q["dropped"] == int(missed>0)
        assert q["unknown_s"] == 0

def test_overrun_across_window_does_not_reset_phase():
    q, r = sample(.5, at=56, count=2)
    assert (q["slot_count"], q["skipped"], q["dropped"]) == (85,29,1)
    assert r["slot_count"] == r["on_time"] == 60
    assert abs(r["t"]-145/60-.001)<.0001

def test_sleep_gap_explicitly_reported_once():
    q, r = sample(6.,count=2)
    assert q["unknown_s"] > 6 and r["unknown_s"] == 0
    assert q["on_time"] == r["on_time"] == 60
