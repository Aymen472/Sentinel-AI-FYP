"""Download one archive of the mirror, check it, keep packet records and small documents only."""
import json,os,subprocess,sys,hashlib,tarfile
s=sys.argv[1];c=json.load(open('/root/data/gh/ICS-PCAP-Challenges/catalog/datasets.json'));c=c if isinstance(c,list) else c['datasets']
m=next(e for e in c if e['slug']==s)['mirror'];O=f'/root/work/b33/{s}/';os.makedirs(O,exist_ok=True)
base='https://github.com/SackOfHacks/ICS-PCAP-Challenges/releases/download/data-v1/'
class Cat:
    def __init__(z): z.p=[];z.i=0;z.f=None;z.h=hashlib.sha256()
    def read(z,n):
        while True:
            if z.f is None:
                if z.i>=len(m['parts']): return b''
                q=m['parts'][z.i];f=O+q['name']
                for _ in range(4):
                    subprocess.run(['curl','-sSL','--fail','-C','-','-o',f,base+q['name']])
                    if os.path.exists(f) and os.path.getsize(f)==q['size']: break
                z.f=open(f,'rb');z.i+=1
            b=z.f.read(n)
            if b: z.h.update(b);return b
            z.f.close();os.remove(z.f.name);z.f=None
k=Cat()
with tarfile.open(fileobj=k,mode='r|',bufsize=1<<20) as t:
    for x in t:
        if not x.isfile(): continue
        n='__'.join(x.name.split('/')[1:]);f=t.extractfile(x)
        if n.endswith(('.pcap.gz','.pcapng.gz')):
            q=subprocess.Popen(['bash','-c','zcat | /root/scripts/pk3thin "$1.v" thin > "$1.p"','x',O+n],stdin=subprocess.PIPE)
            while b:=f.read(1<<22): q.stdin.write(b)
            q.stdin.close();print(n,x.size,'records',q.wait() or os.path.getsize(O+n+'.p')//52,flush=True)
        elif x.size<3e8:
            with open(O+n,'wb') as o:
                while b:=f.read(1<<22): o.write(b)
            print(n,x.size,flush=True)
while k.read(1<<20): pass
print('ARCHIVE',k.h.hexdigest()==m['archive_sha256'],flush=True)
