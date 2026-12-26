import sys;sys.path.insert(0,'/root/scripts')
from seal33 import *
N='nist-csms-process-control-pcs/';b,_=rd(N+'PL001.1')
def macs(p,x):
    s=p[p['src']==x];n,c=np.unique(s['smac'],return_counts=True);return {hex(int(a)):int(z) for a,z in zip(n,c)}
for k in('PL002.1','PL004.1','PL005.1','PL006.1'):
    p,_=rd(N+k);print(k)
    for a in('172.16.3.10','172.16.1.5','172.16.2.5','10.100.0.12','10.100.0.25'):
        o=0
        for q in a.split('.'): o=o*256+int(q)
        print('  ',a,'learn',macs(b,o),'now',macs(p,o))
    ms=np.unique(b['smac'][b['src']!=0]);print('   routers in learning',{hex(int(m)):len(np.unique(b['src'][b['smac']==m])) for m in ms if len(np.unique(b['src'][b['smac']==m]))>3})
