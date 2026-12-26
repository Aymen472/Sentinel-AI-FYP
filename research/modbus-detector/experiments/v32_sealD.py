import sys,glob;sys.path.insert(0,'/root/scripts')
import pk3io,pandas as pd,numpy as np;from site_monitor31 import *;from site_monitor import ALERTS,incidents
SiteMonitor._learn_ml=lambda s,w:setattr(s,'forest',None)
f=lambda k:pk3io.load(glob.glob(f'/root/data/x/ics25/*/raw_data/{k}/*.pcap.gz')[0])
p,v=f('normal');mid=p['ts'].min()+(p['ts'].max()-p['ts'].min())/2;c=lambda a,lo:a[a['ts']>=mid] if lo else a[a['ts']<mid]
M={'v3.1':SiteMonitor31().learn([c(p,0)],[c(v,0)]),'v3':SiteMonitor().learn([c(p,0)],[c(v,0)])}
for n,(q,x) in {'normal 2nd half':(c(p,1),c(v,1)),'fault':f('fault'),'attack':f('attack')}.items():
    w=((q['ts']-q['ts'].min())//10).astype(int);al=set(np.unique(w));at=set(w[np.isin(q['smac'],[0x0242c0a80029,0x0242c0a8002a,0x0242c0a8002b])]);no=al-at;hrs=len(no)/360
    for k,m in M.items():
        A=m.check(q,x)
        if k=='v3': A=A[A.check.isin(ALERTS)].assign(level='urgent')
        u=A[A.level=='urgent'];uw=set(u.w);fa=u[u.w.isin(no)];r=A[(A.level=='review')&A.w.isin(no)]
        print(n,k,'| attack',len(at&uw),'/',len(at),'| normal urgent',len(no&uw),'/',len(no),'incidents',len(incidents(fa[['w','check','subject']])) if len(fa) else 0,'review',len(r),'hours %.1f'%hrs,'| false',fa.groupby('check').w.nunique().to_dict(),'review',r.check.value_counts().to_dict(),'| attack by',u[u.w.isin(at)].groupby('check').w.nunique().to_dict() if at else '')
