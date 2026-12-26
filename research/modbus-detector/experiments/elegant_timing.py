import sys,glob,os;sys.path.insert(0,'/root/scripts')
from pkio import *;import pandas as pd
R='/root/data/x/elegant/elegant-plc-dos-mitm/IEEE_DataPort/'
S0=192<<24|168<<16
for d in ['DoS/single_flood_rate_1_t1','DoS/single_flood_rate_1_t2','DoS/single_flood_rate_2_t1','DoS/single_amp_t1','DoS/single_amp_t2','DoS/multiple_flood_0100_0125/capture','DoS/multiple_amp_0130_0200/capture']:
    fs=sorted(glob.glob(R+d+'/*.pcap*'));a=np.concatenate([load(f) for f in (fs if len(fs)<10 else fs[:3]+fs[-3:])])
    loc=((a['src']>>16)==(S0>>16))&((a['dst']>>16)==(S0>>16));t0=a['ts'].min();ext=a[~loc]
    print('\n##',d,len(a),'ext',len(ext),'first ext +%.1fs'%(ext['ts'].min()-t0),'last ext +%.1f'%(ext['ts'].max()-t0),'end +%.1f'%(a['ts'].max()-t0))
    print(pd.DataFrame(dict(m=((a['ts']-t0)//60).astype(int),loc=loc,ext=~loc)).groupby('m').sum().T.to_string(max_cols=14))
    e=pd.DataFrame({k:ext[k] for k in('dst','dp','sp','proto','flags','plen')});print(e.groupby(['proto','flags']).size().to_dict(), 'dp',e.dp.value_counts().head(4).to_dict(),'dst',e.dst.map(ip).value_counts().head(3).to_dict(),'srcs per',ext['src'].size/len(np.unique(ext['src'])))
    l=a[loc];g=pd.DataFrame({k:l[k] for k in('src','dst','sp','dp','proto')});print(' local 5tuples',len(g.drop_duplicates()),'flags S',int(((l['flags']&18)==2).sum()),'rst',int(((l['flags']&4)>0).sum()),'mb frames',int((l['nfr']>0).sum()))
for d in ['MiTM/MiTM_ARP_Poisoning','MiTM/MiTM_Full_Chain','MiTM/normal_PLC_traffic']:
  for f in sorted(glob.glob(R+d+'/*')):
    a=load(f);t0=a['ts'].min();atk=a['smac']==0x904c745a;print('\n##',f[len(R):],len(a),'dur %.0f'%(a['ts'].max()-t0),'syn',int(((a['flags']&18)==2).sum()),'rst',int(((a['flags']&4)>0).sum()),'mb',int((a['nfr']>0).sum()),'fc',np.unique(a['fc'],return_counts=True),'atkmac',int(atk.sum()))
    if atk.any(): r=np.unique(((a['ts'][atk]-t0)//30).astype(int));print('  30s bins with attacker mac',r.min(),r.max(),len(r))
    b=np.unique(((a['ts']-t0)//30).astype(int),return_counts=True)[1];print('  pk/30s',b[:40].tolist())
