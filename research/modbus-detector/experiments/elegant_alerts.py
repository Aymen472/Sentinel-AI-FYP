import sys;sys.path.insert(0,'/root/scripts')
import pandas as pd,numpy as np,elegant_flows
from pkio import *
D=pd.read_parquet('/root/work/eleg_scored.parquet');D=D[~D.site.eq('eleg-mitm')];o=[]
for g,d in D.groupby('group'):
    a=np.concatenate([load(f) for f in elegant_flows.G[g]]);e=a[(a['src']>>16)!=(192<<8|168)]['ts'];e.sort()
    en=d.t+d['Flow Duration']/1e6;n=np.searchsorted(e,en+60)-np.searchsorted(e,d.t);o.append(d.assign(flood=np.where(n>0,'flood_or_60s_after','quiet')))
D=pd.concat(o);print(D.groupby(['site','flood'])[['v4','allow','proto','ML','all']].agg(['sum','size']).iloc[:,[0,1,2,4,6,8]].to_string())
q=D[D['all']];print(q.groupby(['group','flood','Src IP','Src Port','Dst IP']).size().reset_index(name='n').groupby(['group','flood','Src IP','Dst IP']).agg(flows=('n','sum'),ports=('Src Port','nunique')).to_string())
x=q[q.group=='eleg-sf1b'][['t','Src IP','Src Port','Dst IP','Dst Port','Protocol','Flow Duration','Total Fwd Packet','Total Bwd packets','mb_req','mb_resp','mb_badlen']];print(x.iloc[::12].to_string())
