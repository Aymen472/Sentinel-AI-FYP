import pandas as pd,json
D=pd.read_parquet('/root/work/eleg_scored.parquet');R=['192.168.10.2','192.168.11.2','192.168.12.2']+['192.168.20.%d'%i for i in range(2,6)]
C=['v4','v4site','allow','proto','ML','allow+proto','all'];m=(D.site!='eleg-mitm')&~(D['Src IP'].isin(R)&D['Dst IP'].isin(R));print('flood flows inside 192.168/16:',m.sum())
D.loc[m,'y']=1;D.loc[m,'family']='flood_spoofed';g=D.groupby(['site','y']);r=g[C].sum();r.insert(0,'n',g.size());print(r.to_string());r.reset_index().to_csv('/root/work/eleg_corrected.csv',index=False)
