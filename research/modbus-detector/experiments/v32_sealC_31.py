import sys,glob,os;sys.path.insert(0,'/root/scripts')
import pk3io,pandas as pd,numpy as np;from pk3io import ip;from site_monitor31 import *;from site_monitor import incidents,ALERTS
SiteMonitor._learn_ml=lambda s,w:setattr(s,'forest',None);O='/root/work/tu/'
def rd(day):
    fs=sorted(glob.glob(O+day+'*.p'));return np.concatenate([np.fromfile(f,pk3io.R) for f in fs]),np.concatenate([np.fromfile(f[:-2]+'.v',pk3io.V) for f in fs])
B0=(192<<24)|(168<<16)|(10<<8);ATK=B0+91;TG=[B0+92,B0+93,B0+132]
def clean(p): X=[ATK]+TG;return p[~(np.isin(p['src'],X)|np.isin(p['dst'],X))]
def run(name,m,p,v,old=None):
    w=((p['ts']-p['ts'].min())//10).astype(int);al=set(np.unique(w));a=(p['src']==ATK);an=set(w[a|(p['dst']==ATK)]);at=set(w[(a&np.isin(p['dst'],TG))|(np.isin(p['src'],TG)&(p['dst']==ATK))]);no=al-an
    A=m.check(p,v)
    if old: A=A[A.check.isin(ALERTS)].assign(level='urgent')
    u=A[A.level=='urgent'];uw=set(u.w);aw=set(A.w);r=A[(A.level=='review')&A.w.isin(no)];fa=u[u.w.isin(no)];H=len(no)/360
    print(name,'| attack windows urgent',len(at&uw),'/',len(at),'| normal h %.1f'%H,'urgent windows',len(no&uw),'/',len(no),'(%.2f%%)'%(100*len(no&uw)/max(1,len(no))),'incidents',len(incidents(fa[['w','check','subject']])) if len(fa) else 0,'review',len(r),'| false',{k:(n,sorted({ip(s) for s in fa.subject[fa.check==k]})[:4]) for k,n in fa.groupby('check').w.nunique().items()},'| review',r.check.value_counts().to_dict(),'| attacker named by',A[A.subject==ATK].groupby('check').w.nunique().to_dict(),flush=True);return A
def trio(tag,p1,v1,first,tests):
    t=p1['ts'].min();k=p1['ts']<first-600;c=clean(p1);end=c['ts'].max();L={'short, before attack':(p1[k],v1[v1['ts']<first-600]),'long':(c,v1),'last 2 h of long':(c[c['ts']>end-7200],v1[v1['ts']>end-7200]),'last 30 min of long':(c[c['ts']>end-1800],v1[v1['ts']>end-1800])}
    for n,(a,b) in L.items():
        if not len(a): print(n,'empty');continue
        m=SiteMonitor31().learn([a],[b]);print('\n#',tag,'learn',n,'%.1f h'%((a['ts'].max()-a['ts'].min())/3600),'devices',len(m.ips),'controllers',[ip(x) for x in m.controllers])
        for tn,(p,v) in tests.items(): run(tn,m,p,v)
    m=SiteMonitor().learn([c],[v1])
    for tn,(p,v) in tests.items(): run('VERSION 3, long, '+tn,m,p,v,1)
if __name__=='__main__':
    T=lambda s:pd.Timestamp(s,tz='Europe/Vienna').timestamp()
    if sys.argv[1]=='A': p,v=rd('a_day1');trio('Oct',p,v,T('2023-10-23 10:46:41'),{'a_day2':rd('a_day2')})
