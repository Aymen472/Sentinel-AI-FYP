"""Whole-capture split. Written before any model was trained or scored."""
import pandas as pd,numpy as np,glob,os
F='/root/work/feat/';W='/root/work/'
SPLIT={'train':['cic-ben_14','cic-ben_18','cic-scada_01','cic-scada_04','cic-scada_07','cic-ied_00','cic-ied_04','cic-ied_08','coi1-'],
 'val':['cic-ben_22','cic-scada_10','cic-ied_12','coi2-'],
 'test_same':['cic-ben_26','cic-ben_30','cic-scada_13','cic-scada_16','cic-ied_16','cic-ext_00','coi3-'],
 'test_new':['lem-','aeg-','c4ot-','icsflow','zero-']}
CAP={'train':(40000,8000),'val':(60000,8000),'test_same':(100000,20000),'test_new':(100000,20000)}
rng=np.random.default_rng(7);out=[];tab=[]
for s,ps in SPLIT.items():
    for p in sorted(glob.glob(F+'*.parquet')):
        g=os.path.basename(p)[:-8]
        if not any(g.startswith(x) for x in ps): continue
        d=pd.read_parquet(p);lab=g.split('-')[0].rstrip('123') if g!='icsflow' else 'icsflow'
        # closing leftovers (no Modbus payload) of an attack connection are neither attack nor normal evidence
        a=d['Src IP'].astype(str)+':'+d['Src Port'].astype(str);b=d['Dst IP'].astype(str)+':'+d['Dst Port'].astype(str)
        k=pd.Series(np.where(a<b,a+'|'+b,b+'|'+a));o=np.argsort(d.t.values,kind='stable')
        prev=pd.Series(d.y.values[o]).groupby(k.values[o]).shift(1).values;pv=np.empty(len(d));pv[o]=prev
        rem=(d.y==0)&(d.mb_req+d.mb_resp==0)&(pv==1);d.loc[rem.values,'y']=-1
        # nothing is graded before one minute of context exists
        tab.append(dict(split=s,lab=lab,group=g,flows=len(d),attack=int((d.y==1).sum()),benign=int((d.y==0).sum()),excluded=int((d.y==-1).sum())))
        d=d[d.y>=0];cb,ca=CAP[s];kp=[]
        for (y,fa),x in d.groupby(['y','family']):
            c=ca if y else cb;kp.append(x.index.values if len(x)<=c else rng.choice(x.index.values,c,replace=False))
        d=d.loc[np.sort(np.concatenate(kp))].copy();d['lab'],d['split']=lab,s;out.append(d)
D=pd.concat(out,ignore_index=True)
for c in D.columns:
    if D[c].dtype=='float64' and c!='t': D[c]=D[c].astype('float32')
D.to_parquet(W+'all.parquet');T=pd.DataFrame(tab);T.to_csv(W+'split_table.csv',index=False)
print(T.groupby(['split','lab'],sort=False)[['flows','attack','benign','excluded']].sum())
print(D.groupby(['split','lab','y'],sort=False).size().unstack())
print(D[D.split=='test_new'].groupby(['lab','family']).size())
