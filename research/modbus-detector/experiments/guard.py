import sys,glob,os,json,re;sys.path.insert(0,'/root/scripts')
import numpy as np,pandas as pd,elegant_flows
from concurrent.futures import ProcessPoolExecutor as P
from pkio import load
import assemble2 as A2,feats as F
W='/root/work/';G={**json.load(open(W+'groups.json')),**elegant_flows.G};A=F.A
C='/root/data/x/coimbra-modbus-tcp-scada/coimbra-modbus-tcp-scada/'
for f in glob.glob(C+'captures1_v2/mitm/*')+glob.glob(C+'captures*/ping*/*'):
    G['coi%s-%s'%(re.search(r'captures(\d)',f)[1],os.path.basename(f)[9:-8].replace(',','p'))]=[f]
t0=pd.read_parquet(W+'feat/eleg-sf1a.parquet',columns=['t']).t.min()
S={k:v for k,v in A2.S.items() if k not in('aeg','cic-ied')}
S['coi']=(S['coi'][0],[g for g in G if g.startswith('coi') and 'clean' not in g])
S['icsflow']=({'icsflow':'+1800'},['icsflow'])
S['eleg-single']=({'eleg-sf1a':'+330'},['eleg-sf1a','eleg-sf1b','eleg-sf2a','eleg-sf2b','eleg-amp1','eleg-amp2']);S['eleg-multi']=({'eleg-mflood':'+235'},['eleg-mflood','eleg-mamp']);S['eleg-mitm']=({'eleg-norm1':None},['eleg-norm2','eleg-arp','eleg-chain'])
def rd(g): return np.concatenate([load(f) for f in G[g]])
def pr(a): return np.unique(a['src'].astype('u8')<<np.uint64(32)|a['smac'])
def cutof(a,c): return None if c is None else a['ts'].min()+(a['ts'].max()-a['ts'].min())/3 if c=='/3' else a['ts'].min()+float(c) if isinstance(c,str) else c
REAL=[A(x) for x in('192.168.10.2','192.168.11.2','192.168.12.2','192.168.20.2','192.168.20.3','192.168.20.4','192.168.20.5')]
def atk(g,a):
    if g.startswith('coi'): return a['smac']==0x29e6140d
    if g=='icsflow': return a['smac']==0xc0a80029
    if g.startswith('cic-ext'): return a['src']==A('185.175.0.7')
    if g.startswith('c4ot'): return ~np.isin(a['src'],F.LEG)
    if g.startswith('eleg'): return a['smac']==0x904c745a if g[5:] in('arp','chain','norm2') else ~np.isin(a['src'],REAL)
    return None
def one(x):
    s,g,know,cut=x;a=rd(g)
    if cut: a=a[a['ts']>=cut]
    if g.startswith('cic-scada'): return None
    ips=np.unique(know>>np.uint64(32));r1=~np.isin(a['src'].astype('u8'),ips);r2=~r1&~np.isin(a['src'].astype('u8')<<np.uint64(32)|a['smac'],know)
    t=atk(g,a);t=np.zeros(len(a),bool) if t is None else t
    w=((a['ts']-a['ts'].min())//10).astype('i8');u,i=np.unique(w,return_inverse=True);b=lambda m:np.bincount(i,m)>0
    k='mitm' if 'mitm' in g else 'ping' if 'ping' in g else 'eleg-'+g[5:] if g.startswith('eleg') else 'other'
    d=pd.DataFrame(dict(site=s,kind=k,g=g,att=b(t),r1=b(r1),r2=b(r2)));d['any']=d.r1|d.r2
    if (~d.att&d['any']).any(): d.attrs['fp']=[(g,'.'.join(str(int(q)>>z&255) for z in(24,16,8,0)),int(n)) for q,n in zip(*np.unique(a['src'][(r1|r2)&~t],return_counts=True))][:6]
    return d
if __name__=='__main__':
    J=[]
    with P(4) as e:
        for s,(bs,ev) in S.items():
            ks=[];cut={}
            for g,a in zip(bs,e.map(rd,bs)):
                c=cutof(a,bs[g]);cut[g]=c;ks.append(pr(a if c is None else a[a['ts']<c]))
            if s=='cic': ev=[g for g in ev if g.startswith(('cic-ben_26','cic-ben_30','cic-ext'))]
            k=np.unique(np.concatenate(ks));J+=[(s,g,k,cut.get(g)) for g in ev]
        R=[r for r in e.map(one,J) if r is not None]
    fp=[x for r in R for x in r.attrs.get('fp',[])]
    for r in R: r.attrs={}
    D=pd.concat(R);D.to_parquet(W+'guard.parquet');g=D.groupby(['site','kind','att'])[['r1','r2','any']].sum();g.insert(0,'windows',D.groupby(['site','kind','att']).size());print(g.to_string());print(len(fp),fp[:25])
