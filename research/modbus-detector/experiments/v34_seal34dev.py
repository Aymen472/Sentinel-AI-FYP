import sys,glob;sys.path.insert(0,'/root/scripts')
import pk3io,pandas as pd,numpy as np;from pk3io import ip;from site_monitor33 import SiteMonitor33;from site_monitor34 import SiteMonitor34;from site_monitor32 import SiteMonitor31;from site_monitor import incidents
from concurrent.futures import ProcessPoolExecutor as P
O='/root/work/b33/'
def rd(k):
    f=sorted(glob.glob(O+k+'*.p'));assert f,k
    return np.concatenate([np.fromfile(x,pk3io.R) for x in f]),np.concatenate([np.fromfile(x[:-2]+'.v',pk3io.V) for x in f])
def V(p,v): return {'3.2':SiteMonitor31().learn([p],[v]),'3.4':SiteMonitor34().learn([p],[v])}
def win(p): return ((p['ts']-p['ts'].min())//10).astype(int)
def line(n,k,A,at,no):
    u=A[A.level=='urgent'];uw=set(u.w);f=u[u.w.isin(no)];H=len(no)/360
    return f"{n:34} v{k} | attack {len(at&uw)}/{len(at)} | normal {len(no&uw)}/{len(no)} in {H:.1f} h, incidents {len(incidents(f[['w','check','subject']])) if len(f) else 0}, review {int(((A.level=='review')&A.w.isin(no)).sum())} | false {({c:(int(x.w.nunique()),[ip(s) for s in x.subject.unique()[:3]]) for c,x in f.groupby('check')})} | attack by {({c:int(x.w.nunique()) for c,x in u[u.w.isin(at)].groupby('check')})}"
def E():
    p,v=rd('sandworm-apt-wams/');T=lambda s:pd.Timestamp('2025-02-18 '+s,tz='UTC').timestamp();print('capture',pd.to_datetime([p['ts'].min(),p['ts'].max()],unit='s'))
    c=T('11:05:50');M=V(p[p['ts']<c],v[v['ts']<c]);q=p[p['ts']>=c];w=win(q);B=[(192<<24)|(168<<16)|(126<<8)|x for x in(20,176)];a=(np.isin(q['src'],B)|np.isin(q['dst'],B))&(q['ts']>=T('11:05:59'));at=set(w[a]);al=set(range(w.max()+1))
    print('attacker packets in learning',int((np.isin(p['src'],B)|np.isin(p['dst'],B))[p['ts']<c].sum()))
    d=pd.read_csv(glob.glob(O+'sandworm*/*.csv')[0]);d.columns=[x.strip() for x in d.columns];L=d[d[d.columns[-1]]!='Normal'];lw=((pd.to_datetime(L['Timestamp']).dt.tz_localize('UTC').map(lambda t:t.timestamp())-q['ts'].min())//10).astype(int)
    for k,m in M.items():
        A=m.check(q,v[v['ts']>=c]);print(line('Sandworm',k,A,at,al-at));uw=set(A.w[A.level=='urgent']);x=lw.isin(uw);print('   labelled flows in an urgent window',{n:(int(g.sum()),len(g)) for n,g in x.groupby(L[d.columns[-1]])},'first step flagged' if lw.min() in uw else '','| subjects',{ip(s):int(n) for s,n in A[(A.level=='urgent')&A.w.isin(at)].groupby('subject').w.nunique().sort_values().tail(4).items()})
def f1(k):
    M=V(*rd('nist-csms-process-control-pcs/PL001.1'));p,v=rd('nist-csms-process-control-pcs/'+k);n=set(range(win(p).max()+1));return [line(k,x,m.check(p,v),set(),n) for x,m in M.items()]
def g1(k):
    a,b=zip(*[rd(f'medical-waste-incinerator-s7-1500/day{i}') for i in('01','02')]);M=V(np.concatenate(a),np.concatenate(b));p,v=rd('medical-waste-incinerator-s7-1500/'+k);n=set(range(win(p).max()+1));return [line(k,x,m.check(p,v),set(),n) for x,m in M.items()]
if __name__=='__main__':
    E()
    K=sorted({x.split('/')[-1].split('__')[0] for x in glob.glob(O+'nist*/*.p')}-{'PL001.1-baseline'});G=sorted(x.split('/')[-1].split('.')[0] for x in glob.glob(O+'medical*/*.p'))[2:]
    with P(3) as e:
        for r in list(e.map(f1,K))+list(e.map(g1,G)): print('\n'.join(r))
