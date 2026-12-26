import sys,os;sys.path.insert(0,'/root/scripts')
import eleg3 as E,feats as F,assemble2 as A2,numpy as np,pandas as pd,glob
from concurrent.futures import ProcessPoolExecutor as P
import sealA as Z
G={'d4c-'+s.split('_')[0]+('alt' if s.endswith('_alt') else ''):[Z.R+s+'/network_tap.pcapng.gz'] for s in Z.SC};E.G=G;F.G=G
def label(g,f,a,fi,st,en): return np.zeros(len(f),'i1'),np.full(len(f),'',object)
F.label=label
if __name__=='__main__':
    with P(4) as e:
        for r in e.map(E.cfm,G): print(*r,flush=True)
        for r in e.map(F.build,G): print(*r,flush=True)
    A2.main({'d4c':({'d4c-S0':None},[g for g in G if g!='d4c-S0'])},'d4c')
