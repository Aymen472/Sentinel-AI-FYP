import sys,json,os,pickle;sys.path.insert(0,'/root/scripts')
import numpy as np,pandas as pd,guard as GU,feats as F,assemble2 as A2,eleg3,pk3io
from site_monitor import *
from concurrent.futures import ProcessPoolExecutor as P
W='/root/work/';G=GU.G;S=dict(GU.S);S['aeg']=A2.S['aeg'];S['cic-ied']=(A2.S['cic-ied'][0],['cic-ied_00','cic-ied_04','cic-ied_12','cic-ied_16'])
S['cic']=(A2.S['cic'][0],['cic-ben_18','cic-ben_26','cic-ben_30','cic-ext_00','cic-scada_01','cic-scada_10','cic-scada_13'])
co=[g for g in S['coi'][1] if '6h' not in g and '12h' not in g];S['coi']=(S['coi'][0],co)
import importlib,inspect
exec(inspect.getsource(F.label).replace('def label','def label0') if False else '')
L0=None
spec=importlib.util.spec_from_file_location('feats0','/root/scripts/feats.py');F0=importlib.util.module_from_spec(spec);spec.loader.exec_module(F0);F0.G=G
def rd(g):
    p=[];v=[];n=0
    for f in G[g]:
        a,b=pk3io.load(f,' | /root/scripts/filt' if g=='icsflow' else '');a=a.copy();a['n']+=n;n=int(a['n'].max());p.append(a);v.append(b)
    p=np.concatenate(p);v=np.concatenate(v);o=np.argsort(p['ts'],kind='stable') if (np.diff(p['ts'])<0).any() else None
    return (p if o is None else p[o]),v
def truth(g,p):
    a=p[p['proto']!=254];m=a['proto'];n=len(a);d=np.dtype([(k,a.dtype[k]) for k in('ts','src','dst','sp','dp','proto','flags','nfr','fc','badlen','exc','txid','addr','qty','n')]+[('smac','<u4')])
    b=np.empty(n,d)
    for k in d.names: b[k]=(a[k]&0xffffffff) if k=='smac' else a[k]
    f=pd.DataFrame({'S':a['src'].astype('u8'),'D':a['dst'].astype('u8'),'Protocol':a['proto']});ix=np.arange(n)
    if 'mitm' in g or 'ping' in g: y=(b['smac']==0x29e6140d).astype('i1');fa=np.where(y==1,'mitm' if 'mitm' in g else 'ping_flood','')
    else: y,fa=(eleg3.label if g.startswith('eleg') else F0.label)(g,f,b,ix,a['ts'],a['ts'])
    if g.startswith('eleg') and g[5:] not in('arp','chain','norm1','norm2'):
        q=~(np.isin(a['src'],GU.REAL)&np.isin(a['dst'],GU.REAL));y[q]=1;fa[q]='flood'
    return a['ts'],y,fa
def learn(x):
    s,bs=x;p=[];v=[];cut={}
    for g,c in bs.items():
        a,b=rd(g);t=GU.cutof(a,c) if not isinstance(c,float) else c;cut[g]=t
        if t: b=b[b['ts']<t];a=a[a['ts']<t]
        p.append(a);v.append(b)
    m=SiteMonitor().learn(p,v);pickle.dump((m,cut),open(W+f'mon_{s}.pkl','wb'));return s,sum(map(len,p)),len(m.ips),len(m.pair),len(m.values)
def one(x):
    s,g=x;m,cut=pickle.load(open(W+f'mon_{s}.pkl','rb'));p,v=rd(g);c=cut.get(g)
    ts,y,fa=truth(g,p)
    if g.startswith('cic-scada'): z=(ts>=A2.T('2023-03-21'))&(ts<A2.T('2023-03-22'));y[z]=-1
    if c: k=ts>=c;ts,y,fa=ts[k],y[k],fa[k];p=p[p['ts']>=c];v=v[v['ts']>=c]
    if not len(p): return None
    t0=p['ts'].min();w=((ts-t0)//WINDOW).astype('i8');al=m.check(p,v);al['site']=s;al['g']=g
    d=pd.DataFrame({'w':w,'y':y,'fam':fa});at=d[d.y==1].drop_duplicates(['w','fam'])[['w','fam']];ex=set(d.w[d.y==-1]);allw=np.unique(((p['ts']-t0)//WINDOW).astype('i8'))
    ar=p[(p['proto']==254)&(((p['smac']&0xffffffff)==0x29e6140d)|((p['smac']&0xffffffff)==0xc0a80029)|np.isin(p['src'],[F.A('192.168.127.126'),F.A('185.175.0.7'),F.A('192.168.0.41')]))];ex|=set(((ar['ts']-t0)//WINDOW).astype('i8'))  # attacker's ARP only: neither attack nor normal
    T=pd.DataFrame({'w':allw}).merge(at,how='left');T['fam']=T.fam.fillna('');T=T[~((T.fam=='')&T.w.isin(ex))];T['site']=s;T['g']=g
    return T,al
if __name__=='__main__':
    only=sys.argv[1:]
    with P(4) as e:
        if 'nolearn' not in only:
            for r in e.map(learn,[(s,b) for s,(b,_) in S.items()]): print(*r,flush=True)
        J=[(s,g) for s,(_,ev) in S.items() for g in ev];J.sort(key=lambda x:-sum(os.path.getsize(f) for f in G[x[1]]));R=[r for r in e.map(one,J) if r is not None]
    pd.concat([r[0] for r in R]).to_parquet(W+'v3_truth.parquet');pd.concat([r[1] for r in R]).to_parquet(W+'v3_alerts.parquet')
