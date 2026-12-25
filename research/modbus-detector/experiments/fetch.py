import json,subprocess,sys,hashlib,os
cat=json.load(open('/home/user/data/gh/ICS-PCAP-Challenges/catalog/datasets.json'.replace('/home/user',os.path.expanduser('~'))))
cat=cat if isinstance(cat,list) else cat.get('datasets',cat)
dst=os.path.expanduser('~/data/mirror');os.makedirs(dst,exist_ok=True)
base='https://github.com/SackOfHacks/ICS-PCAP-Challenges/releases/download/data-v1/'
for slug in sys.argv[1:]:
    e=next(x for x in cat if x['slug']==slug)
    for p in e['mirror']['parts']:
        f=f"{dst}/{p['name']}"
        for t in range(4):
            if os.path.exists(f) and os.path.getsize(f)==p['size']: break
            subprocess.run(['curl','-sSL','--fail','-C','-','-o',f,base+p['name']])
        h=hashlib.file_digest(open(f,'rb'),'sha256').hexdigest()
        print(p['name'],p['size'],'OK' if h==p['sha256'] else 'BAD SHA',flush=True)
