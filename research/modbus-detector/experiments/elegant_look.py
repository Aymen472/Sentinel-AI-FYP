import sys,glob,os;sys.path.insert(0,'/root/scripts')
from pkio import *;import pandas as pd
R='/root/data/x/elegant/elegant-plc-dos-mitm/IEEE_DataPort/'
ds=sorted({os.path.dirname(f) for f in glob.glob(R+'**/*.pcap*',recursive=True)})
for d in ds:
    fs=sorted(glob.glob(d+'/*.pcap*'));pick=fs if len(fs)<8 else fs[:2]+[fs[len(fs)//2]]+fs[-2:]
    a=np.concatenate([load(f) for f in pick]);print('\n##',d[len(R):],len(fs),'files, sampled',len(pick),len(a),'pk',pd.to_datetime([a['ts'].min(),a['ts'].max()],unit='s').strftime('%F %T').tolist(),'mb',round(((a['sp']==502)|(a['dp']==502)).mean(),2))
    g=pd.DataFrame({k:a[k] for k in('src','dst','smac','proto','dp')}).groupby(['src','dst','smac','proto']).agg(n=('dp','size'),ports=('dp','nunique')).sort_values('n',ascending=False).reset_index()
    print(' uniq src',g.src.nunique());print('\n'.join(f'   {ip(r.src)}>{ip(r.dst)} mac{int(r.smac):08x} p{r.proto} n{r.n} ports{r.ports}' for r in g.head(9).itertuples()))
