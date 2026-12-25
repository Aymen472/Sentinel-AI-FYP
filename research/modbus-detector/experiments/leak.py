import sys;sys.path.insert(0,'/root/scripts')
from train3 import *
import json,hashlib,glob
tr=(D.role=='train').values;te_=te&(D.site.isin(['cic','cic-ied','coi'])).values
from sklearn.metrics import roc_auc_score as auc
print('ML inputs',len(C),'any address/port/ttl/window input:',[c for c in C if any(w in c.lower() for w in('src ip','dst ip','src port','dst port','ttl','win'))])
r=D[D.role.isin(['train','val','test','cal'])].groupby('role').group.unique().to_dict();G=json.load(open(W+'groups.json'))
F={k:{f for g in v for f in G[g]} for k,v in r.items()};print('capture files',{k:len(v) for k,v in F.items()},'overlaps',{a+'/'+b:len(F[a]&F[b]) for a in F for b in F if a<b},{a+'/'+b:sorted(set(r[a])&set(r[b])) for a in F for b in F if a<b})
hs={k:{hashlib.sha256(open(f,'rb').read(3*2**20)).hexdigest() for f in v} for k,v in F.items()};print('content overlap train/test',len(hs['train']&hs['test']),'val/test',len(hs['val']&hs['test']))
m=fit(tr,C);b=m.predict(X[C]);print('real labels: test AUC',{l:round(auc(y[q],b[q]),4) for l in('cic','cic-ied','coi') for q in[te&(D.site==l).values]})
keep=y.copy();import train2
S0=D.y.copy();i=np.flatnonzero(tr);R=[]
for s in range(3):
    v=S0.values.copy();v[i]=v[np.random.default_rng(s).permutation(i)];train2.D['y']=v;b=train2.fit(tr,C).predict(X[C]);R.append({l:round(auc(keep[q],b[q]),3) for l in('cic','cic-ied','coi') for q in[te&(D.site==l).values]})
print('shuffled D.y (3 seeds) test AUC',R)
