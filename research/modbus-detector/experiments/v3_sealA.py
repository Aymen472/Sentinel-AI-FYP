import sys,glob,os,json;sys.path.insert(0,'/root/scripts')
import numpy as np,pandas as pd
from pk3io import load,ip
from site_monitor import *
R='/root/data/x/d4c/data4cyber-distribution-grid/data4cyber_dataset/';W='/root/work/';from concurrent.futures import ProcessPoolExecutor as P
SC=sorted(os.path.basename(p) for p in glob.glob(R+'S*') if os.path.isdir(p))
def rd(s):
    p,v=load(R+s+'/network_tap.pcapng.gz');L=pd.read_csv(R+s+'/packet_labels.csv',usecols=['packet_index','attack_active','attack_phase','label','attack_type'],low_memory=False);return p,v,L
def one(s):
    p0,v0,_=rd(SC[0]);p,v,L=rd(s);assert L.packet_index.iloc[0]==0 and p['n'].max()<=len(L);i=p['n']-1;lab=L.label.values;att=(lab=='attack');act=L.attack_active.values.astype(bool)
    # labels cover every packet; packets that the reader skips (not IPv4/ARP) are placed by their neighbours
    t0=p['ts'].min();ts=np.interp(np.arange(len(L)),i,p['ts']);w=((ts-t0)//WINDOW).astype('i8');T=pd.DataFrame(dict(w=w,att=att,act=act,ph=L.attack_phase.astype(str).values)).groupby('w').agg(att=('att','any'),act=('act','any'),ph=('ph',lambda x:x.mode()[0])).reset_index();T['s']=s
    out=[];first=ts[att|act].min() if (att|act).any() else None
    for nm in('primary','secondary'):
        a,b=[p0],[v0]
        if nm=='secondary' and first: k=first-10;a.append(p[p['ts']<k]);b.append(v[v['ts']<k])
        m=SiteMonitor().learn([x for x in a if len(x)],b);A=m.check(p,v);A['s']=s;A['run']=nm;out.append(A)
        if nm=='secondary' and first: T['before']=T.w<(first-10-t0)//WINDOW
    return T,pd.concat(out),dict(s=s,packets=len(p),dur=round(p['ts'].max()-t0),attack_packets=int(att.sum()),types=L.attack_type[att].value_counts().to_dict(),ips=len(m.ips))
if __name__=='__main__':
    with P(4) as e: Z=list(e.map(one,SC[1:]))
    pd.concat([z[0] for z in Z]).to_parquet(W+'sealA_t.parquet');pd.concat([z[1] for z in Z]).to_parquet(W+'sealA_a.parquet');[print(z[2]) for z in Z]
    T=pd.concat([z[0] for z in Z]);A=pd.concat([z[1] for z in Z])
    for r in('primary','secondary'):
        a=A[(A.run==r)&A.check.isin(ALERTS)];hit=set(zip(a.s,a.w));T['hit']=[k in hit for k in zip(T.s,T.w)];print('\n==',r);o=[]
        for s,x in T.groupby('s'):
            n=x[~x.att&~x.act];n=n[~n.before.fillna(False).astype(bool)] if r=='secondary' else n;q=x[x.att];f=x.w[x.att|x.act].min();h=x.w[x.hit&(x.w>=f)].min();fa=a[(a.s==s)&a.w.isin(n.w)]
            o.append(dict(s=s,att=len(q),caught=int(q.hit.sum()),normal=len(n),false=int(n.hit.sum()),false_inc=len(incidents(fa)) if len(fa) else 0,first_attack_w=f,first_alert_after_s=(h-f)*10,by_att=a[(a.s==s)&a.w.isin(q.w)].groupby('check').w.nunique().to_dict(),by_false=fa.groupby('check').w.nunique().to_dict()))
        pd.set_option('display.width',250,'display.max_colwidth',150);D=pd.DataFrame(o);print(D.iloc[:,:8].to_string());[print(' ',z['s'],'ATT',z['by_att'],'FALSE',z['by_false']) for z in o];D.to_json(W+f'sealA_{r}.json',orient='records',indent=1)
