import sys;sys.path.insert(0,'/root/scripts')
from seal34 import *
B=(192<<24)|(168<<16)
for f in F+T:
    p,_=rd(f);a=p[p['proto']==254];s=p[(p['unit']==0x32)&(p['dp']==102)];syn=(p['flags']&0x12)==2
    cards={i:{hex(int(m))[-6:]:int(n) for m,n in zip(*np.unique(p['smac'][(p['src']==B+i)],return_counts=True))} for i in(1,2,3,10,77)}
    fn=dict(zip(*[x.tolist() for x in np.unique(s['txid'],return_counts=True)]));wr=s[s['txid']==5];print(f.split('raw__')[1][:26],len(p),'senders',len(np.unique(p['src'])),'cards',len(np.unique(p['smac'])),'arp/h',round(len(a)/((p['ts'][-1]-p['ts'][0])/3600)),'syn',int(syn.sum()),'fn',fn,'write targets',len(np.unique(wr[['addr','qty']])),'\n    ',cards)
