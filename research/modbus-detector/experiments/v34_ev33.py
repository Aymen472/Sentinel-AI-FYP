import sys,pickle;sys.path.insert(0,'/root/scripts')
from dev31 import *;import sealC32 as C;from site_monitor31 import ARP,h;from site_monitor import _service
def ev(m,p):
    t0=p['ts'].min();w=((p['ts']-t0)//10).astype('i8');ok=p['src']!=0;s=_service(p)&ok&(p['proto']!=ARP)&m.inside(p['dst'])&m.inside(p['src'])
    i=np.flatnonzero(s);i=i[~np.isin(m.service_key(p[i]),m.new_services)]
    # a new server answering or an announcement is not a contact with a computer
    d=p['dst'][i];i=i[((d>>24)<224)&((d&255)!=255)];q=p[i]
    return pd.DataFrame(dict(w=w[i],ts=q['ts']-t0,src=q['src'].astype('i8'),dst=q['dst'].astype('i8'),dp=q['dp'].astype(int),proto=q['proto'],new=~np.isin(q['src'],m.ips),newd=~np.isin(q['dst'],m.ips),plc=np.isin(q['dst'],m.controllers)))
def go(a):
    k,x=a
    if k=='tu':
        l,t,_=x;p,v=C.rd(l);m=SiteMonitor31().learn([C.clean(p)],[v]);del p;p,v=C.rd(t);w=((p['ts']-p['ts'].min())//10).astype(int);at=(p['src']==C.ATK);an=set(w[at|(p['dst']==C.ATK)]);ta=set(w[(at&np.isin(p['dst'],C.TG))|(np.isin(p['src'],C.TG)&(p['dst']==C.ATK))]);al=set(range(w.max()+1));return 'tu',t,ev(m,p),ta,al-an
    if k=='d4c':
        p,v,_=S.rd(S.SC[0]);m=SiteMonitor31().learn([p],[v]);p,v,_=S.rd(x);T=pd.read_parquet(W+'sealA_t.parquet');T=T[T.s==x];return k,x[:22],ev(m,p),set(T.w[T.att&(T.ph!='normal')]),set(T.w[~T.att&~T.act])
    if k=='nist':
        p,v=B.load(B.F[B.K[0]]);m=SiteMonitor31().learn([p],[v]);p,v=B.load(B.F[x]);return ('scan' if B.SCAN(x) else 'nist'),x[:22],ev(m,p),set(),set(range(int((p['ts'].max()-p['ts'].min())//10)+1))
    s,g=x;m,cut=pickle.load(open(W+f'mon31_{s}.pkl','rb'));p,v=V.rd(g);c=cut.get(g)
    if c: p=p[p['ts']>=c]
    if not len(p): return None
    T=pd.read_parquet(W+'v3_truth.parquet',filters=[('g','==',g)]);return s,g,ev(m,p),set(T.w[T.fam!='']),set(T.w[T.fam==''])
if __name__=='__main__':
    J=[('tu',('a_day1','a_day2',0)),('tu',('s_day1','s_day2',0))]+[('d4c',s) for s in S.SC[1:]]+[('nist',k) for k in B.K[1:]]+[('old',(s,g)) for s,(_,e) in V.S.items() for g in e]
    with P(3) as e: R=[r for r in e.map(go,J) if r]
    pickle.dump(R,open(W+'ev33.pkl','wb'))
    for s,g,d,at,no in R:
        if len(d):
            a=d[d.w.isin(at)];n=d[d.w.isin(no)];f=lambda z:[(ip(k[0]),'NEW' if k[1] else '',z2.dst.nunique(),len(z2.drop_duplicates(['dst','dp'])),z2.w.nunique(),z2.dp.value_counts().index[:4].tolist()) for k,z2 in sorted(z.groupby(['src','new']),key=lambda q:-len(q[1]))[:4]]
            print(s,g[:24],'ATT',f(a),'| NORMAL',f(n))
