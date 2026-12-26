import sys;sys.path.insert(0,'/root/scripts')
from sealC32 import *
q,_=rd('s_day2');t0=q['ts'].min();w=((q['ts']-t0)//10).astype(int)
for i in(139,201,91):
    for d,p in(('d2',q),('d1',rd('s_day1')[0])):
        x=p[p['src']==B0+i];n,c=np.unique(x['dst'],return_counts=True);o=np.argsort(-c)[:5]
        tm=lambda s:pd.Timestamp(s,unit='s',tz='UTC').tz_convert('Europe/Vienna').strftime('%H:%M')
        print(d,i,len(x),[hex(int(m)) for m in np.unique(x['smac'])][:4],[(ip(n[j]),int(c[j])) for j in o],'mb',int((x['nfr']>0).sum()),(tm(x['ts'][0]),tm(x['ts'][-1])) if len(x) else '')
        if i==139 and d=='d2':
            s=x[(x['flags']&0x12)==2];sw=((s['ts']-t0)//10).astype(int);D=pd.DataFrame(dict(w=sw,d=s['dst'],p=s['dp'])).drop_duplicates();g=D.groupby('w').agg(n=('d','size'),hosts=('d','nunique'),ports=('p','nunique')).query('n>20');print(g.head(6).to_dict('index'),D[D.w.isin(g.index)].p.value_counts().head(5).to_dict())
