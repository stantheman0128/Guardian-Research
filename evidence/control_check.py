"""Run as a subprocess. Patch only this test's memory board, never load the live one."""
from pathlib import Path
from types import SimpleNamespace
import json
import sys
import time
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here.parent),str(here.parent/'docs/capstone/final'),str(here.parent/'docs/capstone/showtime')]
import heavy
heavy.board=lambda:[0]*heavy.SLOTS
import variant as v
import demo
v.B[v.NEW]=1
owner=SimpleNamespace(world=16, pool_cores=5., log=lambda msg:None,
    _mr_ctrl=SimpleNamespace(c=SimpleNamespace()),cfg={'observation':{'sensor_valid_seconds':5}},
    decide=lambda *a,**kw:None,_quiet_ceiling_percent=lambda:None)
assert v.wj.NCPU==16
results=[]
def tick(t,ts,miss=0,busy=.8,unknown=0):
    owner.probe_last={'t':ts,'skipped':miss,'dropped':0,'unknown_s':unknown}
    owner.probe_t=ts
    v.update(owner,t,busy,SimpleNamespace(scores={'h_cpu':1.}),'normal',None,False)
    gov=owner._mr_cpu_gov
    results.append((t,gov.probe_state,gov.waits,gov.pool_cap_cores))
    return gov.pool_cap_cores
assert tick(1,1,6) is None
assert tick(1.2,1,6) is None
cap=tick(2,2,6)
assert cap is not None and cap < 6
assert tick(3,3,6)==cap
assert tick(9,3)==cap
assert tick(10,10,unknown=6)==cap
assert tick(11,11)>cap
assert tick(12,12,6,.4)>cap
print(results)
raw=json.loads((here/'probe_trial.json').read_text())
sample=dict(mode='new',ok=True,fps=None,each=[1]*4,cpu=90,wait=4,disk=2,cores=2,work=10)
rows=[dict(q,**sample,drop=q['drop_pct']) for q in raw]
x=demo.summary(rows)['new']
assert x['loss']==round(100*(1-sum(q['on_time'] for q in raw)/sum(q['slot_count'] for q in raw)),1)
assert demo.summary([dict(sample,drop=1)])['new']['loss'] is None
print(x)
job=v.wj.Job.create()
checks=[]
try:
    for t,state,waits,request in results:
        job.set_cpu(max_cores=request)
        check=job.cpu()
        if request is None:
            assert check['mode']=='none'
        else:
            assert check['mode']=='hard_cap' and abs(request-check['cores'])<.001
        checks.append(check)
    job.set_cpu()
    assert job.cpu()['mode']=='none'
finally:
    job.close()
print(checks)
(here/'local_control.json').write_text(json.dumps(dict(steps=results,readback=checks,summary=x),indent=2))
