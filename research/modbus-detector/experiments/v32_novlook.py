import sys;sys.path.insert(0,'/root/scripts')
from sealC32 import *
p,v=rd('s_day1');k=p['ts']>=clean(p)['ts'].max()-7200;m=SiteMonitor31().learn([clean(p[k])],[v[v['ts']>=p['ts'][k][0]]]);p,v=rd('s_day2')
t0=p['ts'].min();w=((p['ts']-t0)//10).astype(int);A=m.check(p,v);a=p['src']==ATK;at=set(w[(a&np.isin(p['dst'],TG))|(np.isin(p['src'],TG)&(p['dst']==ATK))]);u=A[(A.level=='urgent')]
x=u[u.w.isin(at)];print('attack windows by check/subject',x.groupby(['check','subject']).w.nunique().rename(index=ip,level=1).to_dict())
tm=lambda s:pd.Timestamp(t0+s*10,unit='s',tz='UTC').tz_convert('Europe/Vienna').strftime('%H:%M:%S')
for (c,s),g in u.groupby(['check','subject']): print(c,ip(s),len(g),tm(g.w.min()),tm(g.w.max()))
r=A[(A.level=='review')&A.subject.isin([ATK]+TG)];print([(c,ip(s),tm(q)) for c,s,q in zip(r.check,r.subject,r.w)])
print('attack',tm(min(at)),tm(max(at)));T=[(ip(d),int(n)) for d,n in zip(*np.unique(p['dst'][a],return_counts=True)) if n>200];print('attacker targets',T,'to controllers',int(np.isin(p['dst'][a],m.controllers).sum()))
q=p[(p['src']==B0+55)&(p['nfr']>0)];n,c=np.unique(q['fc'],return_counts=True);print('HMI fc',dict(zip(n.tolist(),c.tolist())))
for f in n:
    z=q[q['fc']==f];print(int(f),[ip(d) for d in np.unique(z['dst'])],np.unique(z['addr'])[:8].tolist(),tm((z['ts'][0]-t0)//10),tm((z['ts'][-1]-t0)//10))
p1,_=rd('s_day1');q=p1[(p1['src']==B0+55)&(p1['nfr']>0)];print('day1',np.unique(q['fc'],return_counts=True))
