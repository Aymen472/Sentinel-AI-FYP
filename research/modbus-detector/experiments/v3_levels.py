import sys;sys.path[:0]=['/root/scripts','/root/repo/research/modbus-detector/v3']
import pandas as pd;from levels import *;from site_monitor import *
W='/root/work/';A=pd.read_parquet(W+'sealA_a.parquet');A=A[(A.run=='primary')&A.check.isin(ALERTS)];T=pd.read_parquet(W+'sealA_t.parquet');A['lv']=A.check.map(level)
for n,q in(('attack',T[T.att]),('normal',T[~T.att&~T.act])):
    o={}
    for s,x in q.groupby('s'):
        a=A[(A.s==s)&A.w.isin(x.w)];u=a[a.lv=='urgent'];o[s[:22]]=(len(x),a.w.nunique(),u.w.nunique(),len(incidents(a)) if len(a) else 0,len(incidents(u)) if len(u) else 0)
    print(n);print(pd.DataFrame(o,index=['windows','any','urgent','inc','urgent inc']).T.to_string())
for r in('primary','secondary'):
    B=pd.concat([z[1] for z in pd.read_pickle(W+f'sealB_{r}.pkl')]);B['lv']=B.check.map(level);B['scan']=B.k.str.startswith(('CL006','CL007'));c=B.assign(cl=B.k.str[:5])
    for sc,b in B.groupby('scan'):
        u=b[b.lv=='urgent'];f=lambda d:sum(len(incidents(x)) for _,x in d.groupby('k'));print(r,'scan' if sc else 'normal','any',b[['k','w']].drop_duplicates().shape[0],f(b),'urgent',u[['k','w']].drop_duplicates().shape[0],f(u),u[['k','w']].drop_duplicates().k.value_counts().to_dict())
D=pd.read_parquet(W+'v3_alerts.parquet');t=pd.read_parquet(W+'v3_truth.parquet');D=D[D.check.isin(ALERTS)].assign(lv=lambda d:d.check.map(level))
n=t[t.fam==''];a=t[t.fam!=''][['site','g','w']].drop_duplicates();h=D[['site','g','w']].drop_duplicates();print('dev attack windows',len(a),len(a.merge(h)),'normal',len(n),len(n[['site','g','w']].merge(h)))
x=n[['site','g','w']].merge(D[D.lv=='urgent'][['site','g','w']].drop_duplicates());print('dev urgent false by site',x.groupby('site').size().to_dict(), n.groupby('site').size().to_dict())
m=pd.Series([z for z in (110,187,184,189,143,151)]).sum();print(m)
