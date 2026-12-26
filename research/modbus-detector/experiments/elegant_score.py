import sys;sys.path.insert(0,'/root/scripts')
import json,hashlib,lightgbm as lgb,pandas as pd,numpy as np
from site_baseline import *;from train4 import proto,limits
W='/root/work/';b=open(W+'modbus_ml.txt','rb').read();assert hashlib.sha256(b).hexdigest().startswith('5cd69579')
j=json.load(open(W+'modbus_ml.json'));m=lgb.Booster(model_file=W+'modbus_ml.txt');D=pd.read_parquet(W+'eleg.parquet');X=pd.read_parquet(W+'eleg_x.parquet');v=np.load(W+'v4eleg.npy');V=0.02011871886248357
D['ml_s']=m.predict(X[j['features']]);D['v4_s']=v;cal=(D.role=='cal').values;D['allow']=X[NOV].max(axis=1).values>0
for c in('proto','ML','v4site'): D[c]=False
for l in D.site.unique():
    q=(D.site==l).values;c=q&cal;t=max(np.quantile(D.ml_s[c],.99),.02) if c.sum()>=200 else j['global_threshold'];print(l,'cal flows',c.sum(),'thr',round(t,4))
    D.loc[q,'ML']=D.ml_s[q]>t;D.loc[q,'proto']=proto(X[q],limits(X[c]));D.loc[q,'v4site']=D.v4_s[q]>np.quantile(D.v4_s[c],.99)
D['v4']=D.v4_s>=V;D['allow+proto']=D['allow']|D.proto;D['all']=D['allow+proto']|D.ML;D['nov']=X[NOV].gt(0).apply(lambda r:','.join(r.index[r]),axis=1)
te=D[(D.role=='test')&(D.y>=0)];C=['v4','v4site','allow','proto','ML','allow+proto','all']
g=te.groupby(['site','y']);r=g[C].sum();r.insert(0,'n',g.size());print(r.to_string());g=te.groupby(['group','y']);r=g[C].sum();r.insert(0,'n',g.size());print(r.to_string())
print(te[te['allow+proto']].groupby(['group','y','nov','proto']).size().to_string());te.to_parquet(W+'eleg_scored.parquet')
print(te[te.group.isin(['eleg-arp','eleg-norm2','eleg-chain'])].groupby(['group','y'])[['Flow IAT Mean','Flow IAT Std','mb_req','mb_resp','ml_s','v4_s','Flow Duration']].median().to_string())
