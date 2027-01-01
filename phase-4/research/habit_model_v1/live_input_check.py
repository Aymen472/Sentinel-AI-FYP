import sys; sys.path[:0]=['/root/w/phase-4/tests','/root/w/phase-4/research/habit_model_v1']
import test_habit_and_visits as T, habit_live as L, habit_model as H
for plugs in ([110],[110,111],[110,111,112],[110]*3):
    hit=L.judge(T.OWN,{"pc-a":[T.at(n,11,20*i%60) for i,n in enumerate(plugs)]},T.UTC); print(plugs,[(h['date'],round(h['score'],2)) for h in hit], H.load()['limit'])
import importlib.util,numpy as np,time
s=importlib.util.spec_from_file_location('hstudy','/root/w/phase-4/research/habit_model_v1/study.py');Y=importlib.util.module_from_spec(s);sys.path.remove('/root/w/phase-4/research/habit_model_v1');s.loader.exec_module(Y)
from datetime import timedelta
x=Y.E.Data("r4.2"); r=x.rel; t0=time.time()
ids=[n for n in r.names if n in x.ins and x.ins[n]["scenario"]==2][:12]+[n for n in r.names if n not in x.ins and r.usb.get(n)][:25]
pcs=set(); [pcs.update(r.pc[r.rows[n]].tolist()) for n in ids]
m=np.flatnonzero(np.isin(r.pc,list(pcs))|np.isin(r.u,[r.names.index(n) for n in ids])); signs=[];drives={}
from datetime import timezone
base=Y.S.E.T0.replace(tzinfo=timezone.utc)
for i in m[np.argsort(r.t[m],kind='stable')].tolist():
    w=base+timedelta(seconds=int(r.t[i])); pc=f"p{r.pc[i]}"
    if r.kind[i]==2: drives.setdefault(pc,[]).append(w)
    elif r.kind[i]<2: signs.append(T.sign(pc,r.names[r.u[i]],w,"4624" if r.kind[i]==0 else "4647"))
live={}
for h in L.judge(signs,drives,timezone.utc): live.setdefault(h["user"],[]).append(h["date"])
same=0
for n in ids:
    act,f=Y.H.features(*Y.events(r,n)); a=[(base+timedelta(days=int(act[i]))).date().isoformat() for i in Y.H.alert_days(Y.H.load(),act,f)]
    l=live.get(n.lower(),[]); same+=a==l
    if a!=l: print(n,n in x.ins,a,l)
print("same",same,"of",len(ids),len(signs),time.time()-t0)
