import sys;sys.path.insert(0,'/root/repo/research/modbus-detector');sys.path.insert(0,'/root/scripts')
import numpy as np,pandas as pd,sealA as Z
from modbus_detector import ModbusDetector
from pk3io import load
W=Z.W;D=pd.read_parquet(W+'d4c.parquet');X=pd.read_parquet(W+'d4c_x.parquet').astype('float32');v=np.load(W+'v4d4c.npy');c=(D.role=='cal').values
m=ModbusDetector();m.set_alarm_levels(X[c]);D['v2']=m.score_features(X).alert.values;D['v4 normal']=v>=.02011871886248357;D['v4 site']=v>np.quantile(v[c],.99);print('cal flows',c.sum(),'learning flows',D.blen.iloc[0],'v2 thr',m.threshold)
T=pd.read_parquet(W+'sealA_t.parquet');A=pd.read_parquet(W+'sealA_a.parquet');A=A[(A.run=='primary')&A.check.isin(Z.ALERTS)];o=[]
for s in Z.SC[1:]:
    g='d4c-'+s.split('_')[0]+('alt' if s.endswith('_alt') else '');d=D[(D.group==g)&(D.role=='test')];p,_=load(Z.R+s+'/network_tap.pcapng.gz');t0=p['ts'].min();x=T[T.s==s].set_index('w');n=int(x.index.max())+1
    a=((d.t-t0)//10).astype(int).clip(0,n-1).values;b=((d.t+d['Flow Duration']/1e6-t0)//10).astype(int).clip(0,n-1).values;r=dict(s=s[:28],flows=len(d))
    H={}
    for k in('v4 normal','v4 site','v2'):
        h=np.zeros(n+1);q=d[k].values;np.add.at(h,a[q],1);np.add.at(h,b[q]+1,-1);H[k]=np.cumsum(h)[:n]>0
    z=np.zeros(n,bool);z[A.w[A.s==s].unique().astype(int)]=True;H['v3']=z
    q=x.index[x.att];nn=x.index[~x.att&~x.act]
    for k,h in H.items(): r[k+' att']=f'{int(h[q].sum())}/{len(q)}';r[k+' false']=f'{int(h[nn].sum())}/{len(nn)}'
    r['v4 normal flows%']=round(d['v4 normal'].mean()*100,1);r['v4site flows%']=round(d['v4 site'].mean()*100,1);r['v2 flows%']=round(d.v2.mean()*100,1);o.append(r)
pd.set_option('display.width',300);r=pd.DataFrame(o);print(r.to_string());r.to_csv(W+'sealcmp.csv',index=False)
A=pd.read_parquet(W+'sealA_a.parquet');A=A[A.run=='primary'];ID=['new_device'];x=T[T.att]
for s,q in x.groupby('s'):
    a=A[(A.s==s)&A.w.isin(q.w)&A.check.isin(Z.ALERTS)];ph=q.set_index('w').ph;print(s,'without new_device:',a[a.check!='new_device'].w.nunique(),'/',len(q),{k:(int(a[(a.check!='new_device')].w[a.w.isin(ph.index[ph==k])].nunique()),int((ph==k).sum())) for k in ph.unique()})
x=T[T.act&~T.att]
for s,q in x.groupby('s'): a=A[(A.s==s)&A.w.isin(q.w)&A.check.isin(Z.ALERTS)];print(s,'active, no attack packet:',len(q),a.groupby('check').w.nunique().to_dict())
from pk3io import ip
n=T[~T.att&~T.act][['s','w']];f=A[A.check.isin(Z.ALERTS)].merge(n);print(f.groupby(['s','check','subject']).size().reset_index(name='n').assign(subject=lambda d:d.subject.map(ip)).to_string())
