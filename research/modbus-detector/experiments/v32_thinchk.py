import sys;sys.path.insert(0,'/root/scripts')
import pk3io,subprocess,tempfile,numpy as np,sealB as B,sealA as S
from site_monitor31 import *
def thin(f):
    t=tempfile.mktemp();o=subprocess.run(['bash','-c',f"zcat '{f}' | /root/scripts/pk3thin {t} thin"],stdout=subprocess.PIPE).stdout;return np.frombuffer(o,pk3io.R),np.fromfile(t,pk3io.V)
for base,tests in((B.F[B.K[0]],[B.F[B.K[9]],B.F[B.K[14]]]),(S.R+S.SC[0]+'/network_tap.pcapng.gz',[S.R+S.SC[4]+'/network_tap.pcapng.gz'])):
    m=SiteMonitor31().learn(*[[x] for x in pk3io.load(base)]);n=SiteMonitor31().learn(*[[x] for x in thin(base)])
    for f in tests:
        a,b=pk3io.load(f),thin(f);A=set(map(tuple,m.check(*a)[['w','check','subject','level']].values));C=set(map(tuple,n.check(*b)[['w','check','subject','level']].values));print(len(a[0]),len(b[0]),len(A),len(C),'differ',len(A^C),list(A^C)[:4])
