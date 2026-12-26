import sys,pickle;sys.path.insert(0,'/root/scripts')
import numpy as np,pandas as pd,sealA as S,sealB as B,dev3 as V;from site_monitor import *;from site_monitor33 import SiteMonitor33 as SiteMonitor31
from concurrent.futures import ProcessPoolExecutor as P
W='/root/work/'
def d4c(s):
    p,v,_=S.rd(S.SC[0]);m=SiteMonitor31().learn([p],[v]);p,v,_=S.rd(s);A=m.check(p,v);T=pd.read_parquet(W+'sealA_t.parquet');x=T[T.s==s];return 'd4c',s[:22],T_(x.w[x.att&(x.ph!='normal')],x.w[~x.att&~x.act],A),A
def nist(k):
    p,v=B.load(B.F[B.K[0]]);m=SiteMonitor31().learn([p],[v]);del p;p,v=B.load(B.F[k]);A=m.check(p,v);n=np.arange(int((p['ts'].max()-p['ts'].min())//10)+1);return 'scan' if B.SCAN(k) else 'nist',k[:22],T_([],n,A),A
def T_(at,no,A):
    at=set(at);no=set(no);u=A[A.level=='urgent'];r=A[A.level=='review'];f=u[u.w.isin(no)];uw=set(u.w)
    return dict(att=len(at),caught=len(at&uw),normal=len(no),urgent=len(no&uw),urgent_inc=len(incidents(f[['w','check','subject']])) if len(f) else 0,review=int(r.w.isin(no).sum()),why=f.groupby('check').w.nunique().to_dict(),why_r=r[r.w.isin(no)].check.value_counts().to_dict())
def learn(s):
    bs=V.S[s][0];p=[];v=[];cut={}
    for g,c in bs.items():
        a,b=V.rd(g);t=V.GU.cutof(a,c) if not isinstance(c,float) else c;cut[g]=t
        if t: b=b[b['ts']<t];a=a[a['ts']<t]
        p.append(a);v.append(b)
    pickle.dump((SiteMonitor31().learn(p,v),cut),open(W+f'mon33_{s}.pkl','wb'))
def old(a):
    s,g=a;m,cut=pickle.load(open(W+f'mon33_{s}.pkl','rb'));p,v=V.rd(g);c=cut.get(g)
    if c: p=p[p['ts']>=c];v=v[v['ts']>=c]
    if not len(p): return None
    A=m.check(p,v);T=pd.read_parquet(W+'v3_truth.parquet',filters=[('g','==',g)]);r=T_(T.w[T.fam!=''],T.w[T.fam==''],A);uw=set(A.w[A.level=='urgent']);r['fam']={f:(len(set(x.w)&uw),x.w.nunique()) for f,x in T[T.fam!=''].groupby('fam')};return s,g,r,A
if __name__=='__main__':
    with P(3) as e:
        R=list(e.map(d4c,S.SC[1:]))+list(e.map(nist,B.K[1:]));list(e.map(learn,V.S));R+=[r for r in e.map(old,[(s,g) for s,(_,ev) in V.S.items() for g in ev]) if r]
    pd.to_pickle(R,W+'dev33.pkl')
    D=pd.DataFrame([dict(site=r[0],g=r[1],**r[2]) for r in R]);C=['att','caught','normal','urgent','urgent_inc','review'];pd.set_option('display.width',250)
    print(D[D.site.isin(['d4c','nist','scan'])][['g']+C].to_string());o=D.groupby('site')[C].sum();o['review_per_day']=(o.review/(o.normal*10/86400)).round(1);o['urgent_inc_per_day']=(o.urgent_inc/(o.normal*10/86400)).round(1);print(o.to_string())
    for s,x in D.groupby('site'):
        z={}
        for w in x.why:
            for k,n in w.items(): z[k]=z.get(k,0)+n
        fam={}
        if 'fam' in x:
            for w in x.fam.dropna():
                for k,(a,b) in w.items(): q=fam.get(k,(0,0));fam[k]=(q[0]+a,q[1]+b)
        print(s,'FALSE urgent',z,'| MISSED',{k:v for k,v in fam.items() if v[0]<v[1]})
