"""Verify saved prototype artifacts reload and score a development row."""
import hashlib,json,os
from pathlib import Path
os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL','2');os.environ.setdefault('CUDA_VISIBLE_DEVICES','-1')
import joblib,numpy as np,tensorflow as tf
BASE=Path(__file__).resolve().parent
RUN=BASE/'runs/genis_candidate_prototype_v1'
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def main():
 freeze=json.loads((RUN/'partition_freeze.json').read_text());config=json.loads((RUN/'model_freeze.json').read_text())
 if sha(RUN/'partition_freeze.json')!=config['partition_manifest_sha256']:raise ValueError('Partition hash mismatch')
 for name,expected in config['model_sha256'].items():
  if sha(RUN/'models'/name)!=expected:raise ValueError('Model hash mismatch')
 if len(config['feature_names'])!=79 or config['feature_names']!=freeze['feature_names']:raise ValueError('Feature contract mismatch')
 with (RUN/'validation.jsonl').open(encoding='utf8') as f:row=json.loads(next(f))
 X=np.array([[row['features'][name] for name in config['feature_names']]],dtype=np.float64)
 rf=joblib.load(RUN/'models/random_forest.pkl');xgb=joblib.load(RUN/'models/xgboost.pkl')
 scaler=joblib.load(RUN/'models/dnn_scaler.pkl');dnn=tf.keras.models.load_model(str(RUN/'models/dnn.keras'))
 scores={'random_forest':float(rf.predict_proba(X)[0,1]),'xgboost':float(xgb.predict_proba(X)[0,1]),
         'dnn':float(dnn(scaler.transform(X).astype('float32'),training=False).numpy().ravel()[0])}
 if any(not np.isfinite(v) or not 0<=v<=1 for v in scores.values()):raise ValueError('Invalid model score')
 total=sum(config['weights'][name]*score for name,score in scores.items())
 result={'state':'saved_prototype_artifact_reload_passed','feature_count':len(config['feature_names']),
    'contract':config['candidate_contract'],'all_model_hashes_verified':True,'development_row_scored':True,
    'model_freeze_sha256':sha(RUN/'model_freeze.json'),'threshold':config['threshold'],
    'all_three_models_loaded':True,'finite_combined_score':bool(np.isfinite(total)),
    'production_approved':False,'accuracy_or_live_path_verified_by_this_check':False}
 (RUN/'artifact_reload_check.json').write_text(json.dumps(result,indent=2),encoding='utf8');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
