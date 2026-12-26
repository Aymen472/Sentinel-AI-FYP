import sys;sys.path.insert(0,'/root/scripts')
from sealC32 import *
q,_=rd('s_day2');t0=q['ts'].min();x=q[(q['src']==B0+139)&(q['dst']==B0+93)];tm=lambda s:pd.Timestamp(s,unit='s',tz='UTC').tz_convert('Europe/Vienna').strftime('%H:%M')
s=x[(x['flags']&0x12)==2];print(len(x),'syn',len(s),'ports',len(np.unique(s['dp'])),np.unique(s['dp'])[:12].tolist(),pd.Series([tm(t) for t in s['ts']]).value_counts().head(8).to_dict())
y=q[(q['src']==B0+91)&(q['dst']==B0+93)];z=y[(y['flags']&0x12)==2];print('91 syn',len(z),'ports',len(np.unique(z['dp'])),'flags',np.unique(y['flags'],return_counts=True))
