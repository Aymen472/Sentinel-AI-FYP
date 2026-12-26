import sys;sys.path.insert(0,'/root/scripts')
from seal33 import *
N='nist-csms-process-control-pcs/';b,_=rd(N+'PL001.1');p,_=rd(N+'PL002.1');q,_=rd(N+'PL003.1')
for a in('172.16.2.1','172.16.1.1','172.16.3.1','10.100.0.177','10.100.0.1'):
    o=0
    for x in a.split('.'): o=o*256+int(x)
    print(a,[{hex(int(m)):int(n) for m,n in zip(*np.unique(z['smac'][z['src']==o],return_counts=True))} for z in (b,p,q)])
c,n=np.unique(np.unique(np.stack([b['smac'],b['src'].astype('u8')],1),axis=0)[:,0],return_counts=True);print({hex(int(x)):int(y) for x,y in zip(c,n) if y>1 or hex(int(x)).startswith('0xe490')})
