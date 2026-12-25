import sys;sys.path.insert(0,'/root/scripts')
import pandas as pd,numpy as np,glob,os
from site_baseline import *
W='/root/work/';T=lambda s:pd.Timestamp(s).timestamp();gs=sorted(os.path.basename(p)[:-8] for p in glob.glob(W+'feat/*.parquet'))
S={ # site: (baseline {group: cut time or None}, evaluated groups)
 'cic':({'cic-ben_14':None},[g for g in gs if g.startswith(('cic-ben','cic-scada','cic-ext')) and g!='cic-ben_14']),
 'cic-ied':({'cic-ied_00':T('2023-03-23 05:00')},[g for g in gs if g.startswith('cic-ied')]),
 'coi':({g:None for g in gs if g.startswith('coi1-clean')},[g for g in gs if g.startswith('coi') and 'clean' not in g]),
 'aeg':({'aeg-normal_1':None,'aeg-normal_2':None},[g for g in gs if g.startswith('aeg-attack')]),
 'c4ot':({f'c4ot-{i:03d}':None for i in(1,2,3,69,70,71)},[g for g in gs if g.startswith('c4ot') and int(g[5:]) not in(1,2,3,69,70,71)]),
 'icsflow':({'icsflow':'+1800'},['icsflow']),
 'lem':({g:None for g in gs if g in('lem-run8','lem-run11','lem-Modbus_polling_only_6RTU2')},[g for g in gs if g.startswith('lem-') and not g.startswith(('lem-run','lem-Modbus'))]),
 'lem-12rtu':({'lem-run1_12rtu1':'/3'},['lem-run1_12rtu1']),'lem-3rtu':({'lem-run1_3rtu_2s':'/3'},['lem-run1_3rtu_2s']),'lem-6rtu':({'lem-run1_6rtu1':'/3'},['lem-run1_6rtu1']),
 'zero':({'zero-2':'/3'},['zero-2'])}
TR=('cic-ben_18','cic-scada_01','cic-scada_04','cic-scada_07','cic-ied_00','cic-ied_04','cic-ied_08','coi1-');VA=('cic-ben_22','cic-scada_10','cic-ied_12','coi2-')
rng=np.random.default_rng(7)
def rd(g):
    d=pd.read_parquet(W+f'feat/{g}.parquet').reset_index(drop=True);r=pd.read_parquet(W+f'req/{g}.parquet')
    a=d['Src IP'].astype(str)+':'+d['Src Port'].astype(str);b=d['Dst IP'].astype(str)+':'+d['Dst Port'].astype(str)
    k=np.where(a<b,a+'|'+b,b+'|'+a);o=np.argsort(d.t.values,kind='stable');pv=np.empty(len(d));pv[o]=pd.Series(d.y.values[o]).groupby(k[o]).shift(1).values
    d.loc[((d.y==0)&(d.mb_req+d.mb_resp==0)&(pv==1)).values,'y']=-1
    # 21 March: the published attack log has lost its hours, so that day cannot be labelled and is not graded
    if g.startswith('cic-scada'): d.loc[(d.t>=T('2023-03-21'))&(d.t<T('2023-03-22')),'y']=-1
    if g=='icsflow': # replies to the attacker host that the exporter split into their own flow
        m=((d['Src IP']=='192.168.0.41')|(d['Dst IP']=='192.168.0.41'))&(d.y==0);d.loc[m,'y']=1;d.loc[m,'family']='reply_to_attacker'
    return d,r
def take(d,r,ix):
    m=np.full(len(d),-1);m[ix]=np.arange(len(ix));q=r[m[r.i.values]>=0].copy();q['i']=m[q.i.values];return d.iloc[ix].reset_index(drop=True),q.reset_index(drop=True)
def cat(L):
    o=0;D=[];R=[]
    for d,r in L: r=r.copy();r['i']+=o;o+=len(d);D.append(d);R.append(r)
    return pd.concat(D,ignore_index=True),pd.concat(R,ignore_index=True)
def samp(d,cb,ca):
    kp=[]
    for (y,f),x in d[d.y>=0].groupby(['y','family']): c=ca if y else cb;kp.append(x.index.values if len(x)<=c else rng.choice(x.index.values,c,replace=False))
    return np.sort(np.concatenate(kp)) if kp else np.array([],int)
def main(S=S,out='all2'):
    rows=[];X=[]
    for s,(bs,ev) in S.items():
        B=[];cut={}
        for g,c in bs.items():
            d,r=rd(g);c=(d.t.min()+(d.t.max()-d.t.min())/3 if c=='/3' else d.t.min()+float(c)) if isinstance(c,str) else c;cut[g]=c
            ix=np.flatnonzero((d.t<c).values) if c else np.arange(len(d));assert (d.y.values[ix]<=0).all();B.append(take(d,r,ix))
        # first 70% of the learning period teaches "normal", last 30% only sets the site alarm level
        fitp=[];calp=[]
        for d,r in B:
            z=d.t.quantile(.7);fitp.append(take(d,r,np.flatnonzero((d.t<=z).values)));calp.append(take(d,r,np.flatnonzero((d.t>z).values)))
        fd,fr=cat(fitp);sb=SiteBaseline().fit(fd,fr);cd,cr=cat(calp);cd['role']='cal';L=[]
        ix=samp(cd,60000,0);L.append(take(cd,cr,ix))
        for g in ev:
            d,r=rd(g)
            if cut.get(g): d.loc[d.t<cut[g],'y']=-1
            role='train' if g.startswith(TR) else 'val' if g.startswith(VA) else 'test';cb,ca={'train':(40000,8000),'val':(60000,8000),'test':(100000,20000)}[role]
            d['role']=role;L.append(take(d,r,samp(d,cb,ca)))
        d,r=cat(L);d['site']=s;d['blen']=len(fd);X.append(sb.transform(d,r));rows.append(d);print(s,len(fd),len(fr),d.groupby(['role','y']).size().to_dict(),flush=True)
    D=pd.concat(rows,ignore_index=True)
    for c in D.columns:
        if D[c].dtype=='float64' and c!='t': D[c]=D[c].astype('float32')
    D.to_parquet(W+out+'.parquet');pd.concat(X,ignore_index=True).to_parquet(W+out+'_x.parquet')
if __name__=='__main__': main()
