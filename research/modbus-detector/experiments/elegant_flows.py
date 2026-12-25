import sys,glob,os,struct,subprocess,json;sys.path.insert(0,'/root/scripts')
from concurrent.futures import ProcessPoolExecutor as P
import gzip,dpkt,numpy as np
import feats as F
R='/root/data/x/elegant/elegant-plc-dos-mitm/IEEE_DataPort/';W=F.W
D={'eleg-sf1a':'DoS/single_flood_rate_1_t1','eleg-sf1b':'DoS/single_flood_rate_1_t2','eleg-sf2a':'DoS/single_flood_rate_2_t1','eleg-sf2b':'DoS/single_flood_rate_2_t2','eleg-amp1':'DoS/single_amp_t1','eleg-amp2':'DoS/single_amp_t2','eleg-mflood':'DoS/multiple_flood_0100_0125/capture','eleg-mamp':'DoS/multiple_amp_0130_0200/capture','eleg-arp':'MiTM/MiTM_ARP_Poisoning','eleg-chain':'MiTM/MiTM_Full_Chain'}
G={k:(lambda f:f if len(f)<=10 else f[:3]+f[-3:])(sorted(glob.glob(R+d+'/*.pcap*'))) for k,d in D.items()}
n=sorted(glob.glob(R+'MiTM/normal_PLC_traffic/*'));G['eleg-norm1']=n[:4];G['eleg-norm2']=n[4:];F.G=G
def cfm(k):
    if os.path.exists(W+f'csv/{k}.ok'): return k,'cached'
    pc=W+f'pcap/{k}.pcap'
    with open(pc,'wb') as o:
        h=False
        for f in G[k]:
            r=dpkt.pcapng.Reader(gzip.open(f,'rb'));assert r.datalink()==1
            if not h: o.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,262144,1));h=True
            for t,b in r: u=int(round(float(t)*1e6));o.write(struct.pack('<IIII',u//10**6,u%10**6,len(b),len(b))+b)
    e=dict(os.environ,LD_LIBRARY_PATH='/opt/cfm/lib/native');e.pop('_JAVA_OPTIONS',None);e.pop('JAVA_TOOL_OPTIONS',None)
    r=subprocess.run(['/usr/lib/jvm/java-8-openjdk-amd64/bin/java','-Xmx2800m','-Djava.library.path=/opt/cfm/lib/native','-cp','/opt/cfm/lib/*','cic.cs.unb.ca.ifm.Cmd',pc,W+'csv'],env=e,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    os.remove(pc);d=W+f'csv/{k}.pcap_Flow.csv';n=sum(1 for _ in open(d,'rb')) if os.path.exists(d) else -1
    if n>0 and r.returncode==0: open(W+f'csv/{k}.ok','w').close()
    return k,n if n>0 else r.stdout[-400:]
def label(g,f,a,fi,st,en):
    n=len(f);y=np.zeros(n,'i1');fa=np.full(n,'',object)
    if g in('eleg-arp','eleg-chain'):
        q=(a['smac']==0x904c745a)&(fi>=0)&(a['nfr']+a['badlen']+(a['proto']==6)>0);m=np.zeros(n,bool);m[fi[q]]=True;fa[m]='mitm_'+g[5:]
    elif g.startswith('eleg-norm'): m=np.zeros(n,bool)
    else:
        L=lambda x:(x>>np.uint64(16))==(192<<8|168);m=~(L(f.S.values)&L(f.D.values));fa[m]=np.where(f['Protocol'].values==17,'udp_flood_spoofed','syn_flood_spoofed')[m]
    y[m]=1;return y,fa
F.label=label
if __name__=='__main__':
    with P(3) as e:
        for r in e.map(cfm,G): print(*r,flush=True)
    with P(3) as e:
        for r in e.map(F.build,G): print(*r,flush=True)
