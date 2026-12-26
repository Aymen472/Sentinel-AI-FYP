import sys;sys.path[:0]=['/root/scripts','/root/repo/research/modbus-detector/v3']
import pandas as pd,sealA as S,sealB as B;from levels import *;from site_monitor import *
SiteMonitor._learn_ml=lambda s,w:setattr(s,'forest',None);W=S.W
A=pd.read_parquet(W+'sealA_a.parquet');A=A[(A.run=='primary')&A.check.isin(URGENT)];T=pd.read_parquet(W+'sealA_t.parquet');p,v,_=S.rd(S.SC[0]);m=SiteMonitor().learn([p],[v])
for s in S.SC[1:]:
    p,v,_=S.rd(s);u=set(unknown_controllers(m,p));h=u|set(A.w[A.s==s]);x=T[T.s==s];a=x[x.att];n=x[~x.att&~x.act];ind=a[a.ph!='normal'];print(s[:24],'attack',a.w.isin(h).sum(),len(a),'in attack phases',ind.w.isin(h).sum(),len(ind),'normal',n.w.isin(h).sum(),len(n))
k0=B.K[0];p,v=B.load(B.F[k0]);m=SiteMonitor().learn([p],[v]);Z=pd.concat([z[1] for z in pd.read_pickle(W+'sealB_primary.pkl')]);Z=Z[Z.check.isin(URGENT)];tot=0
for k in B.K[1:]:
    p,_=B.load(B.F[k]);u=set(unknown_controllers(m,p));h=u|set(Z.w[Z.k==k]);tot+=0 if B.SCAN(k) else len(h)
    if h: print(k,'unknown ctl',len(u),'urgent',len(h))
print('NIST non-scan urgent windows',tot,'of 3360')
