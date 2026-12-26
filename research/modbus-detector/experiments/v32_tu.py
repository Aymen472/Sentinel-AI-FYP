"""Stream the TU Wien archive (39 GB): keep only packet records, never the captures."""
import json,os,subprocess,sys,hashlib,tarfile,threading
c=json.load(open('/root/data/gh/ICS-PCAP-Challenges/catalog/datasets.json'));c=c if isinstance(c,list) else c['datasets']
ps=next(e for e in c if e['slug']=='tuwien-smart-factory')['mirror']['parts'];O='/root/work/tu/';os.makedirs(O,exist_ok=True)
base='https://github.com/SackOfHacks/ICS-PCAP-Challenges/releases/download/data-v1/'
r,w=os.pipe()
def feed():
    with os.fdopen(w,'wb') as o:
        for p in ps:
            f=O+p['name']
            for t in range(4):
                subprocess.run(['curl','-sSL','--fail','-C','-','-o',f,base+p['name']])
                if os.path.exists(f) and os.path.getsize(f)==p['size']: break
            with open(f,'rb') as i: ok=hashlib.file_digest(i,'sha256').hexdigest()==p['sha256']
            print(p['name'][-7:],'OK' if ok else 'BAD',flush=True)
            if not ok: os._exit(3)
            with open(f,'rb') as i:
                while b:=i.read(1<<22): o.write(b)
            os.remove(f)
threading.Thread(target=feed,daemon=True).start()
with tarfile.open(fileobj=os.fdopen(r,'rb'),mode='r|') as t:
    for m in t:
        if not m.isfile(): continue
        n=os.path.basename(m.name);f=t.extractfile(m);print(m.name,m.size,flush=True)
        if n.endswith('.pcap.gz'):
            q=subprocess.Popen(['bash','-c',f'zcat | /root/scripts/pk3thin {O}{n[:-8]}.v thin > {O}{n[:-8]}.p'],stdin=subprocess.PIPE)
            while b:=f.read(1<<22): q.stdin.write(b)
            q.stdin.close();print('  records',os.path.getsize(f'{O}{n[:-8]}.p')//52,'exit',q.wait(),flush=True)
        else: open(O+n,'wb').write(f.read())
