"""CICFlowMeter flow CSV + raw packets -> one labelled feature table per capture group (parquet).

Every context value uses only packets seen up to the end of the flow (60 s and 1 h look-back), so it can be computed live.
IP addresses, port numbers, TCP window sizes and TTL are never model inputs: they identify a lab, not an attack.
"""
import sys,os,json,glob,re
sys.path.insert(0,'/root/scripts')
import numpy as np,pandas as pd
from concurrent.futures import ProcessPoolExecutor as P
from pkio import load
W='/root/work/';G=json.load(open(W+'groups.json'));OUT=W+'feat/';os.makedirs(OUT,exist_ok=True)
A=lambda s:sum(int(x)<<(24-8*i) for i,x in enumerate(s.split('.')))
C='/root/data/x/cic/cic-modbus-2023/Modbus Dataset/'
WR=np.isin(np.arange(256),[5,6,15,16,21,22,23]);RD=np.isin(np.arange(256),[1,2,3,4])
def key(src,sp,dst,dp,pr):
    a=src.astype('u8')<<16|sp;b=dst.astype('u8')<<16|dp
    lo,hi=np.minimum(a,b),np.maximum(a,b)
    return lo*np.uint64(0x9E3779B97F4A7C15)^(hi*np.uint64(0xC2B2AE3D27D4EB4F))^pr.astype('u8')
def ciclog(kind):
    d='compromised-scada' if kind=='scada' else 'compromised-ied'
    L=pd.concat([pd.read_csv(f) for f in glob.glob(C+f'attack/{d}/attack logs/*/*.csv') if 'original' not in f])
    L=L[L.TargetIP.astype(str).str.count(r'\.')==3].copy()
    L['t']=(pd.to_datetime(L.Timestamp,format='ISO8601')-pd.Timestamp(0)).dt.total_seconds()
    L=L.sort_values('t',kind='stable'); L['ip']=L.TargetIP.map(A).astype('u8'); return L
FAM=[('Brute','bruteforce_write'),('Replay','replay'),('ength manip','length_manipulation'),('Recon','recon'),('ayload','payload_injection'),('Stack','frame_stacking'),('lood','query_flooding'),('Delay','delay_response'),('False Data','false_data')]
def fam(s):
    for k,v in FAM:
        if k in s: return v
    return 'other'
def label(g,f,a,fi,st,en):
    """-> (y, family). y=-1 means excluded."""
    n=len(f);y=np.zeros(n,'i1');fa=np.full(n,'',object);S,D=f.S.values,f.D.values
    if g.startswith('cic-ext'):
        m=(S==A('185.175.0.7'))|(D==A('185.175.0.7'));y[m]=1;fa[m]='external_attacker'
    elif g.startswith(('cic-scada','cic-ied')):
        kind=g[4:].split('_')[0];L=ciclog(kind);L=L[(L.t>a['ts'][0]-60)&(L.t<a['ts'][-1]+60)]
        atk=A('185.175.0.3') if kind=='scada' else A('185.175.0.5')
        L['f']=L.Attack.map(fam);L=L[L.f!='other']
        ok=(fi>=0)&(a['nfr']+a['badlen']>0);ix=np.flatnonzero(ok)
        if kind=='ied':  # the log gives the Modbus transaction id: one manipulated answer per event
            E=L[~L.Attack.str.contains('omplete|Sending response')]
            ix=ix[(a['src'][ix]==atk)&(a['dst'][ix]==A('185.175.0.2'))];ix=ix[np.argsort(a['ts'][ix],kind='stable')];tt=a['ts'][ix];tx=a['txid'][ix]
            for r in E.itertuples():
                q=slice(np.searchsorted(tt,r.t-.05),np.searchsorted(tt,r.t+12));h=ix[q][tx[q]==int(r.TransactionID)%65536]
                if len(h):
                    v=np.unique(fi[h]); y[v]=-1 if r.f=='replay' else 1; fa[v]='in_position_only' if r.f=='replay' else r.f
        else:            # requests of the compromised HMI inside the logged start..complete window of that target
            ix=ix[(a['src'][ix]==atk)&(a['dp'][ix]==502)];ix=ix[np.argsort(a['ts'][ix],kind='stable')]
            for tgt,E in L.groupby('ip'):
                iy=ix[a['dst'][ix]==tgt];tt=a['ts'][iy]
                start=E[~E.Attack.str.contains('omplete')];done=E[E.Attack.str.contains('omplete')]
                for fm,Z in start.groupby('f'):
                    t0=Z.t.values;dn=np.sort(done.t[done.f==fm].values)
                    if len(dn): j=np.searchsorted(dn,t0);t1=np.where(j<len(dn),dn[np.minimum(j,len(dn)-1)],t0);t1=np.where(t1-t0>120,t0,t1)
                    else: t1=t0
                    pad=.003;hi=np.searchsorted(np.sort(t0)-pad,tt,side='right');lo=np.searchsorted(np.sort(t1)+pad,tt)
                    h=iy[hi>lo]
                    if fm=='bruteforce_write': h=h[a['fc'][h]==5]
                    v=np.unique(fi[h]);y[v]=1;fa[v]=fm
    elif g.startswith('coi'):
        m=np.zeros(n,bool);q=(a['smac']==0x29e6140d)&(fi>=0);m[fi[q]]=True;y[m]=1;fa[m]='query_flooding' if 'Query' in g else 'syn_flood'
    elif g=='icsflow':
        m=np.zeros(n,bool);q=(a['smac']==0xc0a80029)&(fi>=0);m[fi[q]]=True
        L=pd.read_csv('/root/data/x/ics-flow-icssim/ics-flow-icssim/attacker_machine_summary.csv')
        off=a['ts'][0]-pd.Timestamp('2022-09-16 09:14:39').timestamp()
        y[m]=1;fa[m]='other'
        for r in L.itertuples():
            h=m&(st<=r.endStamp+5)&(en>=r.startStamp-1);fa[h]=r.attack
    elif g.startswith('aeg-attack'):
        i=g.split('_')[1];d=[x for x in glob.glob('/root/data/x/aegis*/**/output_attack_%s.pcap.gz'%i,recursive=True)][0].split('/Network_Level/Merged')[0]
        L=pd.read_csv(glob.glob(d+'/Network_Level/Flow/*Labeled.csv')[0],low_memory=False);L=L[(L.label==1)&L.sender_address.astype(str).str.count(r'\.').eq(3)&L.receiver_address.astype(str).str.count(r'\.').eq(3)&(L.protocol!='ARP')]
        nm=os.path.basename(d)
        for (s,r),X in L.groupby(['sender_address','receiver_address']):
            m=np.flatnonzero(((S==A(s))&(D==A(r)))|((S==A(r))&(D==A(s))))
            lo=np.searchsorted(np.sort(X.end.values)+.01,st[m]);hi=np.searchsorted(np.sort(X.start.values)-.01,en[m],side='right')
            y[m[hi>lo]]=1;fa[m[hi>lo]]=nm
    elif g.startswith('c4ot'):
        ok=[A('192.168.127.6'),A('192.168.127.20')];atk=A('192.168.127.126');i=int(g[5:])
        if not(i<=3 or 69<=i<=71):
            ext=~(np.isin(S,LEG)&np.isin(D,LEG));y[ext]=1;fa[ext]='nmap_scan' if i<=81 else 'takeover'
    elif g.startswith('lem-'):
        p=G[g][0];cs=re.sub(r'(\(\d+\))?\.pcap$','_labeled.csv',p)
        lab=pd.read_csv(cs,sep=';',header=None)[1].values
        bad=np.zeros(n,bool);q=(fi>=0);q=q&(lab[np.minimum(a['n']-1,len(lab)-1)]==1);bad[fi[q]]=True;y[bad]=1;fa[bad]=g[4:].split('_modbus')[0]
    return y,fa
LEG=[A('192.168.127.%d'%i) for i in(6,10,11,13,20,21,23,24,30,31,33,100,255)]+[A('224.0.0.%d'%i) for i in(1,2,18,22,251,252)]+[A('239.255.255.250'),A('255.255.255.255')]
def build(g):
    if os.path.exists(OUT+g+'.parquet'): return g,'cached'
    a=np.concatenate([load(f) for f in G[g]])
    if g.startswith(('cic','coi')) is False or True: a=a[(a['proto']==6)|(a['proto']==17)]
    f=pd.read_csv(W+f'csv/{g}.pcap_Flow.csv',low_memory=False);f.columns=[c.strip() for c in f.columns]
    if not len(f): return g,'no flows'
    f['S']=f['Src IP'].map(A).astype('u8');f['D']=f['Dst IP'].map(A).astype('u8')
    st=f['Timestamp'].values.astype('f8')/1e6;en=st+f['Flow Duration'].values/1e6
    fk=key(f.S.values,f['Src Port'].values.astype('u8'),f.D.values,f['Dst Port'].values.astype('u8'),f['Protocol'].values)
    pk=key(a['src'],a['sp'].astype('u8'),a['dst'],a['dp'].astype('u8'),a['proto'])
    # packet -> flow: latest flow of the conversation that started at or before the packet
    base=min(a['ts'][0],st.min());o=np.lexsort((st,fk));fks,sts=fk[o],st[o]
    u,inv0=np.unique(fks,return_inverse=True);ip=np.searchsorted(u,pk);ipc=np.minimum(ip,len(u)-1);has=u[ipc]==pk
    span=max(a['ts'].max(),st.max())-base+10
    comp=inv0*span+(sts-base);r=np.searchsorted(comp,ipc*span+(a['ts']-base)+2e-6,side='right')-1
    fi=np.where(has&(r>=0),o[np.maximum(r,0)],-1);bad=(fi>=0)&(fk[np.maximum(fi,0)]!=pk);fi[bad]=-1
    y,fa=label(g,f,a,fi,st,en);n=len(f)
    # ---- Modbus content per flow
    mb=(a['nfr']>0)&(fi>=0);rq=mb&(a['dp']==502);rs=mb&(a['sp']==502);cnt=lambda m:np.bincount(fi[m],minlength=n).astype('f4')
    M={}
    nr=cnt(rq);M['mb_req']=nr;M['mb_resp']=cnt(rs);M['mb_unanswered']=(nr-M['mb_resp'])/np.maximum(nr,1)
    fc=a['fc'];d=np.maximum(nr,1);M['mb_write_frac']=cnt(rq&WR[fc])/d;M['mb_read_frac']=cnt(rq&RD[fc])/d;M['mb_other_frac']=cnt(rq&~WR[fc]&~RD[fc])/d
    M['mb_exc_frac']=cnt(rs&(a['exc']>0))/np.maximum(M['mb_resp'],1);M['mb_badlen']=cnt((a['badlen']>0)&(fi>=0))
    mx=np.zeros(n,'f4');np.maximum.at(mx,fi[mb],a['nfr'][mb]);M['mb_max_frames']=mx
    q=rq&RD[fc];mq=np.zeros(n,'f4');np.maximum.at(mq,fi[q],a['qty'][q]);M['mb_max_read_qty']=mq
    def distinct(m,*c):
        if not m.any(): return np.zeros(n,'f4')
        k=np.unique(np.stack([fi[m].astype('i8')]+[x[m].astype('i8') for x in c],1),axis=0)[:,0];return np.bincount(k,minlength=n).astype('f4')
    M['mb_addr_ratio']=distinct(rq,a['addr'],fc)/d;M['mb_fc_n']=distinct(rq,fc);M['mb_txid_ratio']=distinct(rq,a['txid'])/d
    # ---- context of the client host (the side that is not port 502; otherwise the flow initiator)
    cl=np.where((f['Src Port']==502)&(f['Dst Port']!=502),f.D.values,f.S.values).astype('u8')
    ts=a['ts'];sr=a['src'].astype('u8');ds=a['dst'].astype('u8');od=np.argsort(ts,kind='stable')
    R=dict(req=(sr,(a['nfr']>0)&(a['dp']==502)));R['wr']=(sr,R['req'][1]&WR[fc]);R['oth']=(sr,R['req'][1]&~WR[fc]&~RD[fc])
    syn=(a['flags']&0x12)==2;R['syn']=(sr,syn&(a['proto']==6));R['rst_in']=(ds,(a['flags']&4)>0);R['exc_in']=(ds,(a['nfr']>0)&(a['sp']==502)&(a['exc']>0));R['bad']=(sr,a['badlen']>0);R['stack']=(sr,(a['nfr']>1)&(a['dp']==502))
    def fresh(m,*c): # first time this combination is seen in 60 s
        z=np.zeros(len(a),bool);i=np.flatnonzero(m);i=i[np.argsort(ts[i],kind='stable')]
        if not len(i): return z
        h=np.zeros(len(i),'u8')
        for x in c: h=(h^x[i].astype('u8'))*np.uint64(0x9E3779B97F4A7C15);h^=h>>np.uint64(29)
        j=np.argsort(h,kind='stable');hh=h[j];tt=ts[i][j];new=np.ones(len(i),bool);new[1:]=(hh[1:]!=hh[:-1])|(tt[1:]-tt[:-1]>60);z[i[j[new]]]=True;return z
    R['hosts']=(sr,fresh(syn|R['req'][1],sr,ds));R['ports']=(sr,fresh(syn,sr,ds,a['dp']));R['addrs']=(sr,fresh(R['req'][1],sr,ds,a['addr'],fc))
    X={}
    uc,ci=np.unique(cl,return_inverse=True);end=en+1e-6
    for k,(who,m) in R.items():
        i=od[m[od]];w=np.searchsorted(uc,who[i]);wc=np.minimum(w,len(uc)-1);ok=uc[wc]==who[i];c2=np.sort(wc[ok]*(span+7200)+(ts[i][ok]-base+3700))
        at=lambda t:np.searchsorted(c2,ci*(span+7200)+np.maximum(t-base+3700,0),side='right')
        e=at(end);X['c60_'+k]=(e-at(end-60)).astype('f4')
        if k in('req','wr','syn'):
            up=np.clip(end-base,60,3600);h=(e-at(end-3600)).astype('f4')*60/up;X['c1h_'+k]=h.astype('f4');X['r_'+k]=((X['c60_'+k]+1)/(h+1)).astype('f4')
    X['c60_wr_frac']=X['c60_wr']/np.maximum(X['c60_req'],1)
    df=pd.concat([f.drop(columns=['Flow ID','Label','S','D']),pd.DataFrame({**M,**X})],axis=1)
    df['is502']=((f['Src Port']==502)|(f['Dst Port']==502)).astype('i1');df['y']=y;df['family']=fa;df['group']=g;df['t']=st;df['npk']=np.bincount(fi[fi>=0],minlength=n)
    q=np.unique(np.stack([fi[rq].astype('i8'),a['src'][rq].astype('i8'),a['dst'][rq].astype('i8'),fc[rq].astype('i8'),a['addr'][rq].astype('i8')],1),axis=0)
    os.makedirs(W+'req',exist_ok=True);pd.DataFrame(q,columns=['i','cl','sv','fc','addr']).to_parquet(W+'req/'+g+'.parquet')
    df['cl']=cl;df['ot']=np.where(cl==f.S.values,f.D.values,f.S.values);df['svc']=np.where(cl==f.S.values,f['Dst Port'],f['Src Port'])
    df.to_parquet(OUT+g+'.parquet')
    exp=f['Total Fwd Packet']+f['Total Bwd packets']
    return g,f"{n} att={int((y==1).sum())} pktmatch={np.mean(np.abs(exp-df.npk)<=1):.3f} {pd.Series(fa[y==1]).value_counts().to_dict()}"
if __name__=='__main__':
    ks=[k for k in G if any(k.startswith(x) for x in sys.argv[1:])]
    with P(int(os.environ.get('J','4'))) as e:
        for r in e.map(build,ks): print(*r,flush=True)
