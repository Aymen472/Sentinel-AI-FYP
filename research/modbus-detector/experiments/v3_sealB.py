import sys,glob,os;sys.path.insert(0,'/root/scripts')
import numpy as np,pandas as pd
from pk3io import load,ip
from site_monitor import *
from concurrent.futures import ProcessPoolExecutor as P
R='/root/data/x/nist/nist-csms-robotics-crs/';F={os.path.basename(d):d+'/pcaps/capture.pcap.gz' for d in sorted(glob.glob(R+'CL*')) if os.path.exists(d+'/pcaps/capture.pcap.gz')};K=list(F)
SCAN=lambda k:k.startswith(('CL006','CL007'))
def one(a):
    k,nm=a
    p,v=load(F[k]);i=K.index(k);o=dict(k=k[:34],packets=len(p),minutes=round((p['ts'].max()-p['ts'].min())/60,1),mb=round(float((p['nfr']>0).mean()),2),scan=SCAN(k));w=int((p['ts'].max()-p['ts'].min())//WINDOW)+1;o['windows']=w;D=[]
    for ls in[K[:1] if nm=='primary' else [x for x in K[:i] if not SCAN(x)]]:
        z=[load(F[x]) for x in ls];m=SiteMonitor().learn([a for a,_ in z],[b for _,b in z]);del z;A=m.check(p,v);A=A[A.check.isin(ALERTS)];o[nm+'_false']=A.w.nunique();o[nm+'_inc']=len(incidents(A)) if len(A) else 0;o[nm+'_by']=A.groupby('check').w.nunique().to_dict()
        D.append(A.assign(k=k,run=nm))
    return o,pd.concat(D)
if __name__=='__main__':
    print(len(K),K[:1])
    part=sys.argv[1]
    if part!='report':
        J=[(k,'primary') for k in K[1:]] if part=='primary' else [(k,'secondary') for k in K[1:]]
        with P(3 if part=='primary' else 1,max_tasks_per_child=1) as e: Z=list(e.map(one,J))
        pd.to_pickle(Z,f'/root/work/sealB_{part}.pkl');sys.exit()
    Z=pd.read_pickle('/root/work/sealB_primary.pkl');Y=pd.read_pickle('/root/work/sealB_secondary.pkl')
    d=pd.DataFrame([{**y[0],**z[0]} for z,y in zip(Z,Y)]);Z=Z+Y;pd.set_option('display.width',250);print(d[['k','packets','minutes','mb','windows','primary_false','primary_inc','secondary_false','secondary_inc']].to_string());[print(r.k,r.primary_by,'|',r.secondary_by) for r in d.itertuples()]
    print(d.groupby('scan')[['windows','primary_false','primary_inc','secondary_false','secondary_inc']].sum());d.to_json('/root/work/sealB.json',orient='records',indent=1);pd.concat([z[1] for z in Z]).to_parquet('/root/work/sealB_a.parquet')
