"""Tuesday files (not labelled): score every finished file with version 3.2, then drop its records to save disk space."""
import sys,time,re,pickle;sys.path.insert(0,'/root/scripts')
from sealC32 import *
p,v=rd('a_day1');m=SiteMonitor31().learn([clean(p)],[v]);del p;done=set();K=[]
while True:
    L=open('/root/work/tu.log').read();fin=re.findall(r'(a_day_tuesday_dos\.pcap\.part\d+)\.pcap\.gz \d+\n(?:part\d+ OK\n)*  records (\d+)',L)
    new=[(f,int(n)) for f,n in fin if f not in done]
    for f,n in new:
        done.add(f)
        if not n: print(f,'skipped by the old reader',flush=True);continue
        if not os.path.exists(O+f+".p"): continue
        if int(f[-3:])%5 and int(f[-3:])<56: os.remove(O+f+".p") if os.path.exists(O+f+".p") else None;continue
        p=np.fromfile(O+f+'.p',pk3io.R);print(pd.to_datetime([p['ts'][0],p['ts'][-1]],unit='s').strftime('%m-%d %H:%M:%S').tolist(),len(p),end=' ');A=run(f[-7:],m,p,np.fromfile(O+f+'.v',pk3io.V));print('   urgent in all windows',A[A.level=='urgent'].groupby('check').w.nunique().to_dict(),flush=True);t0=p['ts'].min();K.append((f,t0,A));pickle.dump(K,open('/root/work/tue.pkl','wb'));del p;os.remove(O+f+'.p')
    if 's_day' in L and not new: break
    time.sleep(5)
