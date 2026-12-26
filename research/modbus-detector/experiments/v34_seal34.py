import sys,glob;sys.path.insert(0,'/root/scripts')
import pk3io,pandas as pd,numpy as np;from pk3io import ip;from site_monitor34 import SiteMonitor34;from site_monitor33 import SiteMonitor33;from site_monitor32 import SiteMonitor31;from site_monitor import incidents
from concurrent.futures import ProcessPoolExecutor as P
O='/root/work/b34/geothermal-well-scada-ids-2026/';F=sorted(glob.glob(O+'*train*.p'));T=sorted(glob.glob(O+'*test*.p'))
rd=lambda f:(np.fromfile(f,pk3io.R),np.fromfile(f[:-2]+'.v',pk3io.V))
def one(a):
    d,fs=a;M=[]
    x=[rd(f) for f in F[:d]]
    for n,c in (('3.4',SiteMonitor34),('3.2',SiteMonitor31)):
        if n=='3.2' and d!=3: continue
        M.append((n,c().learn([z[0] for z in x],[z[1] for z in x])))
    del x;out=[]
    for f in fs:
        p,v=rd(f);w=((p['ts']-p['ts'].min())//10).astype(int);n=int(w.max())+1
        for k,m in M:
            A=m.check(p,v);u=A[A.level=='urgent'];I=incidents(u[['w','check','subject']]) if len(u) else [];t0=p['ts'].min()
            why={c:(int(g.w.nunique()),{ip(s):int(z) for s,z in g.groupby('subject').w.nunique().nlargest(3).items()},pd.to_datetime([t0+10*g.w.min(),t0+10*g.w.max()],unit='s').strftime('%d %H:%M').tolist()) for c,g in u.groupby('check')}
            out.append(dict(days=d,v=k,f=f.split('raw__')[1][:40],hours=round(n/360,1),windows=n,urgent=int(u.w.nunique()),incidents=len(I),review=int((A.level=='review').sum()),why=why,rv=A[A.level=='review'].check.value_counts().to_dict()))
    return out
if __name__=='__main__':
    J=[(3,F[3:8]),(3,F[8:13]),(3,T),(1,F[7:13]),(7,F[7:13])]
    with P(3) as e: R=[x for r in e.map(one,J) for x in r]
    pd.to_pickle(R,'/root/work/seal34.pkl');D=pd.DataFrame(R)
    for r in R: print(*[r[k] for k in ('days','v','f','hours')],'| urgent',r['urgent'],'/',r['windows'],'inc',r['incidents'],'review',r['review'],'|',r['why'],r['rv'])
    D['test']=D.f.str.startswith('test');D['late']=D.f.isin([x.split('raw__')[1][:40] for x in F[7:13]]);print(D[~D.test].groupby(['days','v'])[['hours','windows','urgent','incidents','review']].sum());print(D[D.late].groupby(['days','v'])[['hours','windows','urgent','incidents','review']].sum())
