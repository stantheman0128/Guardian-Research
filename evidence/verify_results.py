"""Run with Python 3.10+ in the extracted evidence folder. No external dependencies."""
import csv, json, statistics as st
from pathlib import Path
d = Path(__file__).resolve().parent
source = d
with (source/'windows.csv').open(encoding='utf8') as f:
    rows=list(csv.DictReader(f))
assert len(rows)==397
results=json.loads((source/'comparison.json').read_bytes())
arms=['off','low','on','new']
totals=[0,0,0]
for arm in arms:
    metrics=[]
    for i in range(1,11):
        w=[x for x in rows if x['arm']==arm and int(x['round'])==i]
        valid=[x for x in w if .99<=float(x['duration_s'])<=5]
        within=[x for x in valid if int(x['within_segment'])==1]
        for k,sub in enumerate((w,valid,within)):totals[k]+=len(sub)
        def gap(obs):
            due=60*sum(float(x['duration_s']) for x in obs)
            done=sum(int(x['frames'])-int(x['late']) for x in obs)
            return max(0,100*(due-done)/due)
        obs=dict(old=st.mean(float(x['original_pct']) for x in w),elapsed=gap(valid),within=gap(within))
        assert all(abs(v-results['rounds'][i-1][arm][k])<.000001 for k,v in obs.items())
        metrics.append(obs)
    print(arm,{k:round(st.mean(r[k] for r in metrics),2) for k in metrics[0]})
assert totals==[315,313,256]
for k in ('elapsed','within'):
    assert all(b['new'][k]<b['on'][k] for b in results['rounds'])
print('Historical replay matched',totals)
live=json.loads((d/'probe_trial.json').read_bytes())
assert len(live)==18
for x in live:
    assert x['slot_count']==x['on_time']+x['dropped']+x['skipped']
    assert abs(x['loss_pct']-100*(1-x['on_time']/x['slot_count']))<.00051
for ms,expected in [(0,10.),(100,18.33),(500,50.83)]:
    part=[x for x in live if x['delay']==ms]
    assert len(part)==6
    med={k:round(st.median(x[k] for x in part),2) for k in ['lag_max_ms','skipped','drop_pct','loss_pct']}
    assert med['loss_pct']==expected
    print(ms,med)
q=json.loads((d/'control_check.json').read_bytes())
actual=q['readback']
assert actual[0]['mode']==actual[1]['mode']=='none'
assert actual[2]['cores']==actual[4]['cores']==5.32 and actual[6]['cores']==7.9808
print('Injection results and controller readback matched.')
