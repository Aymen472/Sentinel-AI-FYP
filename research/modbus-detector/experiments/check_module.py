"""modbus_detector.py must give exactly the alerts of the experiment scripts, on every lab and on ELEGANT."""
import sys
sys.path.insert(0,sys.argv[1])
import numpy as np,pandas as pd
from modbus_detector import ModbusDetector
W='/root/work/'
D=pd.read_parquet(W+'all2.parquet',columns=['site','role','y']);X=pd.read_parquet(W+'all2_x.parquet').astype('float32');R=pd.read_csv(W+'resF.csv')
def run(D,X,l):
    q=(D.site==l).values;d=ModbusDetector();d.set_alarm_levels(X[q&(D.role=='cal').values]);t=q&(D.role=='test').values&(D.y>=0).values;return D[t],d.score_features(X[t])
bad=0
for l in D.site.unique():
    e,s=run(D,X,l);r=R[(R.site==l)&(R.model=='all three')].iloc[0];fp=int(s.alert[e.y==0].sum());rc=s.alert[e.y==1].mean();ok=fp==r.fp and (np.isnan(r.recall) or abs(rc-r.recall)<1e-9);bad+=not ok;print(l,fp,r.fp,rc,r.recall,ok)
E=pd.read_parquet(W+'eleg.parquet',columns=['site','role','y']);XE=pd.read_parquet(W+'eleg_x.parquet');Z=pd.read_parquet(W+'eleg_scored.parquet',columns=['site','all'])
for l in E.site.unique():
    e,s=run(E,XE,l);ok=(s.alert.values==Z['all'][Z.site==l].values).all();bad+=not ok;print(l,int(s.alert.sum()),ok)
sys.exit(bad)
