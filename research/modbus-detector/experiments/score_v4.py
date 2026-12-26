"""Frozen cicids_hybrid_v4 (hash-checked copy), read-only, same scoring as parity/BatchHybrid + 'subflow' adapter."""
import sys,hashlib,json,numpy as np,pandas as pd,joblib,tensorflow as tf
R='/root/repo/';M='/root/v4/';sys.path[:0]=[R+'phase-3/sentinel-ai-inference']
exp=json.load(open(R+'phase-7/config/expected_hashes.json'));txt=json.dumps(exp)
for f in['dnn.keras','dnn_scaler.pkl','hybrid_config.pkl','random_forest.pkl','xgboost.pkl']: assert hashlib.sha256(open(M+f,'rb').read()).hexdigest() in txt,f
from cicflowmeter_adapter import adapt
src=open(R+'phase-3/sentinel-ai-inference/parity/exporter_parity.py').read();i=src.index('IMPROVED_TO_V4 = {');ns={};exec(src[i:src.index('}',i)+1],ns)
c=joblib.load(M+'hybrid_config.pkl');d=pd.read_parquet('/root/work/'+(sys.argv[1] if len(sys.argv)>1 else 'all')+'.parquet').rename(columns=ns['IMPROVED_TO_V4']);d=adapt(d,('subflow',))
X=d[c['feature_columns']].apply(pd.to_numeric,errors='coerce').replace([np.inf,-np.inf],np.nan).fillna(0)
rf=joblib.load(M+'random_forest.pkl');rf.n_jobs=4;xg=joblib.load(M+'xgboost.pkl');nn=tf.keras.models.load_model(M+'dnn.keras');sc=joblib.load(M+'dnn_scaler.pkl')
s=c['weights']['random_forest']*rf.predict_proba(X)[:,1]+c['weights']['xgboost']*xg.predict_proba(X)[:,1]+c['weights']['dnn']*nn.predict(sc.transform(X).astype('float32'),verbose=0,batch_size=16384)[:,0]
np.save('/root/work/v4'+(sys.argv[1] if len(sys.argv)>1 else '')+'.npy',s);print(len(s),c['threshold'],(s>=c['threshold']).mean())
