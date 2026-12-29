"""Isolated probe with a real one-shot sleep. No changes to the service."""
import sys,time,json,importlib.util,statistics
from pathlib import Path
from types import SimpleNamespace
here=Path(__file__).resolve().parent
source=here.parent/'guardian/probe.py'
def collect(delay):
    spec=importlib.util.spec_from_file_location('trial_probe',source)
    probe=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    count=0
    def wait(duration):
        nonlocal count
        count+=1
        time.sleep(duration+(delay/1000 if count==10 else 0))
    probe.time=SimpleNamespace(sleep=wait,perf_counter=time.perf_counter,time=time.time)
    probe.sys=SimpleNamespace(argv=['probe.py','1','--mem-touch-mib','256'])
    output=[]
    def emit(line,**kwargs):
        output.append(json.loads(line))
        raise OSError('one sample')
    probe.print=emit
    probe.main()
    assert count>=10
    q=output[0]
    assert q['on_time']+q['dropped']+q['skipped']==q['slot_count']
    assert q['unknown_s']==0
    assert q['lag_max_ms']>=delay-1
    return dict(delay=delay,**q)
if __name__=='__main__':
    rows=[]
    for r in range(6):
        for d in ((0,100,500) if r%2==0 else (500,100,0)):
            w=collect(d);rows.append(w)
            print(r,d,w['drop_pct'],w['loss_pct'],flush=True)
    (here/'local_trial.json').write_text(json.dumps(rows,indent=2))
    for d in (0,100,500):
        print(d,[statistics.median(r[k] for r in rows if r['delay']==d) for k in ['drop_pct','loss_pct','skipped','lag_max_ms']])
