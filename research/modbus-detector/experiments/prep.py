"""Build one pcap per capture group in ~/work/pcap (header of first chunk + bodies), groups listed in groups.json."""
import glob,os,json,re,gzip,struct,subprocess
X='/root/data/x/';W='/root/work/pcap/';os.makedirs(W,exist_ok=True)
num=lambda p:int(re.search(r'-(\d+)\.pcap',p)[1])
C=X+'cic/cic-modbus-2023/Modbus Dataset/'
G={}
def part(name,fs,k):
    fs=sorted(fs,key=num); 
    for i in range(0,len(fs),k): G[f'{name}_{num(fs[i]):02d}']=fs[i:i+k]
part('cic-ben',glob.glob(C+'benign/network-wide*/**/*.pcap.gz',recursive=True),4)
part('cic-scada',[f for f in glob.glob(C+'attack/compromised-scada/substation-wide*/*.gz') if num(f)>0],3)
part('cic-ied',glob.glob(C+'attack/compromised-ied/trust*/**/*.gz',recursive=True),4)
part('cic-ext',glob.glob(C+'attack/external/network-wide/*.gz'),2)
for f in glob.glob(X+'coimbra*/**/*.pcap.gz',recursive=True):
    if 'pingFlood' in f or 'mitm' in f or '12h' in f: continue
    s=re.search(r'captures(\d)',f)[1]; G['coi%s-%s'%(s,os.path.basename(f)[9:-8].replace(',','p'))]=[f]
for f in glob.glob(X+'aegis*/**/*.pcap.gz',recursive=True): G['aeg-'+os.path.basename(f)[7:-8]]=[f]
for f in glob.glob(X+'zero*/**/*Normal*.pcap.gz',recursive=True): G['zero-'+os.path.basename(f)[-10:-8].strip('_v')]=[f]
G['icsflow']=glob.glob(X+'ics-flow*/**/*.pcap.gz',recursive=True)
for f in glob.glob('/root/data/Modbus_dataset/*.pcap'): G['lem-'+re.sub(r'[^\w]','',os.path.basename(f)[:-5])]=[f]
for i in list(range(1,82))+[90,92,94,95]: G[f'c4ot-{i:03d}']=glob.glob(X+f'cyber4ot/**/Cyber4OT_{i:03d}.pcapng.gz',recursive=True)
json.dump(G,open('/root/work/groups.json','w'),indent=1)
print(len(G),{k.split('-')[0] for k in G})
