import sys;sys.path.insert(0,'/root/scripts')
import assemble2 as A2,pandas as pd,numpy as np
W='/root/work/';t0=pd.read_parquet(W+'feat/eleg-sf1a.parquet',columns=['t']).t.min()
S={'eleg-single':({'eleg-sf1a':'+330'},['eleg-sf1a','eleg-sf1b','eleg-sf2a','eleg-sf2b','eleg-amp1','eleg-amp2']),
'eleg-multi':({'eleg-mflood':'+235'},['eleg-mflood','eleg-mamp']),'eleg-mitm':({'eleg-norm1':None},['eleg-norm2','eleg-arp','eleg-chain'])}
A2.main(S,'eleg')
