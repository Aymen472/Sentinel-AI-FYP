import numpy as np,subprocess,tempfile,os,shlex
PK3=os.environ.get('PK3',os.path.join(os.path.dirname(os.path.abspath(__file__)),'pk3'))  # build with: gcc -O2 -o pk3 pk3.c
R=np.dtype([('ts','<f8'),('src','<u4'),('dst','<u4'),('smac','<u8'),('sp','<u2'),('dp','<u2')]+[(k,'u1') for k in('proto','flags','ttl','nfr','fc','exc','badlen','unit')]+[(k,'<u2') for k in('plen','txid','addr','qty')]+[('lat','<f4'),('n','<u4')])
V=np.dtype([('ts','<f8'),('cl','<u4'),('sv','<u4'),('unit','u1'),('fc','u1'),('addr','<u2'),('prev','<u2'),('val','<u2'),('first','u1')])
def load(p,pre=''):
    fd,t=tempfile.mkstemp();os.close(fd)
    try:
        c=('zcat' if p.endswith('.gz') else 'cat')+' -- '+shlex.quote(p)+pre+' | '+PK3+' '+t
        r=subprocess.run(['bash','-c',c],stdout=subprocess.PIPE)
        if r.returncode: raise RuntimeError(f'pk3 failed on {p}: {r.returncode}')
        return np.frombuffer(r.stdout,R),np.fromfile(t,V)
    finally: os.remove(t)
ip=lambda x:'.'.join(str((int(x)>>s)&255) for s in(24,16,8,0))
