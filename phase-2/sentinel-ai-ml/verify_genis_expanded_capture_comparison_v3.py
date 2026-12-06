"""Independently reload development artifacts and reproduce validation metrics."""
import json,os
from pathlib import Path
os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL','2');os.environ.setdefault('CUDA_VISIBLE_DEVICES','-1')
import joblib,numpy as np,tensorflow as tf
from train_genis_expanded_capture_comparison_v3 import ROOT,sha,load,measure

def main():
 freeze_file=ROOT/'development_freeze.json';freeze=json.loads(freeze_file.read_text());report_file=ROOT/'validation_comparison.json';report=json.loads(report_file.read_text())
 if sha(freeze_file)!=report['development_freeze_sha256']:raise ValueError('Freeze mismatch')
 for name,expected in report['model_sha256'].items():
  if sha(ROOT/'models'/name)!=expected:raise ValueError('Model hash mismatch')
 V,y,_=load('validation',freeze)
 rf=joblib.load(ROOT/'models/random_forest.pkl');xgb=joblib.load(ROOT/'models/xgboost.pkl');scaler=joblib.load(ROOT/'models/dnn_scaler.pkl');dnn=tf.keras.models.load_model(str(ROOT/'models/dnn.keras'))
 probs={'random_forest':rf.predict_proba(V)[:,1],'xgboost':xgb.predict_proba(V)[:,1],
        'dnn':dnn.predict(scaler.transform(V).astype('float32'),batch_size=1024,verbose=0).ravel()}
 for name,weights in report['hybrid_weights'].items():probs[name]=sum(weights[k]*probs[k] for k in weights)
 for name,p in probs.items():
  if not np.isfinite(p).all():raise ValueError('Invalid scores')
  expected=report['comparisons'][name];actual=measure(y,p,expected['threshold'])
  if actual['confusion_matrix']!=expected['validation']['confusion_matrix']:raise ValueError('Validation counts changed for '+name)
 result={'state':'development_artifacts_reload_and_validation_counts_verified','candidate_count':len(probs),
  'development_freeze_sha256':sha(freeze_file),'comparison_sha256':sha(report_file),
  'fresh_test_scored':False,'independent_accuracy_verified':False,'production_approved':False}
 out=ROOT/'artifact_reproduction_check.json'
 if out.exists():raise FileExistsError(out)
 out.write_text(json.dumps(result,indent=2),encoding='utf8');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
