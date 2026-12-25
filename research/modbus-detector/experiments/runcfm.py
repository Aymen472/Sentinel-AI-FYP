"""prep one group pcap -> official CICFlowMeter -> gzip-free csv; then delete the temporary pcap."""
import json,os,sys,subprocess,gzip,shutil,struct
sys.path.insert(0,'/root/scripts')
from concurrent.futures import ProcessPoolExecutor as P
W='/root/work/';G=json.load(open(W+'groups.json'));os.makedirs(W+'csv',exist_ok=True);os.makedirs(W+'pcap',exist_ok=True)
def op(f): return gzip.open(f,'rb') if f.endswith('.gz') else open(f,'rb')
def go(k):
    dst=W+f'csv/{k}.pcap_Flow.csv'
    if os.path.exists(W+f'csv/{k}.ok'): return k,'cached'
    pc=W+f'pcap/{k}.pcap'
    if G[k][0].endswith('.pcapng.gz'):
        import dpkt
        with op(G[k][0]) as i, open(pc,'wb') as o:
            r=dpkt.pcapng.Reader(i); o.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,262144,r.datalink()))
            for t,b in r: o.write(struct.pack('<IIII',int(t),int(round((float(t)-int(t))*1e6))%1000000,len(b),len(b))+b)
    elif k.startswith('aeg'):   # Linux cooked capture inside pcapng -> Ethernet pcap (only the link header is replaced)
        import dpkt
        with op(G[k][0]) as i, open(pc,'wb') as o:
            r=dpkt.pcapng.Reader(i);dl=r.datalink();H={113:16,276:20}.get(dl);o.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,262144,1))
            for t,b in r:
                if H: b=b'\x02'+bytes(5)+b'\x02'+bytes(5)+(b[:2] if H==20 else b[14:16])+b[H:]
                u=int(round(float(t)*1e6));o.write(struct.pack('<IIII',u//10**6,u%10**6,len(b),len(b))+b)
    else:
        with open(pc,'wb') as o:
            for n,f in enumerate(G[k]):
                pr=subprocess.Popen(['bash','-c',('zcat' if f.endswith('.gz') else 'cat')+' -- "$1"'+(' | /root/scripts/filt' if k=='icsflow' else ''),'_',f],stdout=subprocess.PIPE)
                if n: pr.stdout.read(24)
                shutil.copyfileobj(pr.stdout,o,1<<20); pr.wait()
    e=dict(os.environ,LD_LIBRARY_PATH='/opt/cfm/lib/native');e.pop('_JAVA_OPTIONS',None);e.pop('JAVA_TOOL_OPTIONS',None)
    r=subprocess.run(['/usr/lib/jvm/java-8-openjdk-amd64/bin/java','-Xmx2800m','-Djava.library.path=/opt/cfm/lib/native','-cp','/opt/cfm/lib/*','cic.cs.unb.ca.ifm.Cmd',pc,W+'csv'],env=e,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    os.remove(pc); n=sum(1 for _ in open(dst,'rb')) if os.path.exists(dst) else -1
    if n>0 and r.returncode==0: open(W+f'csv/{k}.ok','w').close()
    return k,n if n>0 else r.stdout[-400:]
if __name__=='__main__':
    ks=[k for k in G if any(k.startswith(a) for a in sys.argv[1:])] or list(G)
    with P(4) as e:
        for r in e.map(go,ks): print(*r,flush=True)
