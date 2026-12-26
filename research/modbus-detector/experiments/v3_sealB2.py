"""Secondary NIST run with little memory: learn every capture alone, then join the learned sets (they are unions and maxima, so this equals learning all at once)."""
import sys;sys.path.insert(0,'/root/scripts')
from sealB import *
def part(k):
    p,v=load(F[k]);SiteMonitor._learn_ml=lambda s,w:setattr(s,'forest',None);m=SiteMonitor().learn([p],[v]);return m,v,float(p['ts'].max()-p['ts'].min())
def join(Z):
    m=SiteMonitor();U=lambda a:np.unique(np.concatenate([getattr(z[0],a) for z in Z]))
    for a in('ips','macs','ttls','services','functions','registers','known_macs'): setattr(m,a,U(a))
    m.max_pdus=max(z[0].max_pdus for z in Z);m.bad_ok=any(z[0].bad_ok for z in Z);m.forest=None
    g=pd.concat([z[0].pair for z in Z]).groupby(level=[0,1]);m.pair=g.max();m.pair['windows']=g.windows.sum()
    t=sum(z[2] for z in Z);m.use_range=t>=MIN_RANGE_TIME;m._learn_values(np.concatenate([z[1] for z in Z]))
    if t<MIN_VALUE_TIME: m.values['n']=0;m.status_keys=m.status_keys[:0]
    return m
def run(a):
    k,m=a;p,v=load(F[k]);A=m.check(p,v);A=A[A.check.isin(ALERTS)];o=dict(k=k[:34],secondary_false=A.w.nunique(),secondary_inc=len(incidents(A)) if len(A) else 0,secondary_by=A.groupby('check').w.nunique().to_dict());return o,A.assign(k=k,run='secondary')
if __name__=='__main__':
    with P(3) as e:
        M=dict(zip(K,e.map(part,K)));J=[(k,join([M[x] for x in K[:i] if not SCAN(x)])) for i,k in enumerate(K) if i]
        chk=run((K[1],SiteMonitor().learn([load(F[K[0]])[0]],[load(F[K[0]])[1]])));Z=list(e.map(run,J));print('join check',chk[0]==Z[0][0])
    pd.to_pickle(Z,'/root/work/sealB_secondary.pkl')
