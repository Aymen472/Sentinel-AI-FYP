import numpy as np,subprocess,sys
D=np.dtype([('ts','<f8'),('src','<u4'),('dst','<u4'),('sp','<u2'),('dp','<u2'),('proto','u1'),('flags','u1'),('plen','<u2'),('nfr','u1'),('fc','u1'),('badlen','u1'),('exc','u1'),('txid','<u2'),('addr','<u2'),('qty','<u2'),('n','<u4'),('smac','<u4')])
def load(p):
    c=f"zcat -- '{p}'" if p.endswith('.gz') else f"cat -- '{p}'"
    return np.frombuffer(subprocess.run(['bash','-c',c+' | /root/scripts/pk'],stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout,D)
ip=lambda x:'.'.join(str((int(x)>>s)&255) for s in(24,16,8,0))
