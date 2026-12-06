"""Score only the frozen validation-selected candidate once on source-corresponded test."""
import hashlib,json,os
from collections import Counter
from pathlib import Path
os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL','2');os.environ.setdefault('CUDA_VISIBLE_DEVICES','-1')
import joblib,numpy as np,tensorflow as tf
from sklearn.metrics import accuracy_score,balanced_accuracy_score,confusion_matrix,precision_score,recall_score,f1_score
RUN=Path(__file__).resolve().parent/'runs/genis_expanded_capture_comparison_v3'
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def main():
 result_path=RUN/'fresh_test_results.json'
 if result_path.exists() or (RUN/'fresh_test_scoring_started.json').exists():raise FileExistsError('Fresh test already scored or attempted; refusing reuse')
 freeze_file=RUN/'fresh_test_freeze.json';freeze=json.loads(freeze_file.read_text());comp_file=RUN/'validation_comparison.json';comp=json.loads(comp_file.read_text())
 dev_file=RUN/'development_freeze.json';dev=json.loads(dev_file.read_text());test=RUN/'fresh_test.jsonl'
 if sha(comp_file)!=freeze['model_selection_sha256'] or sha(dev_file)!=freeze['development_freeze_sha256'] or sha(test)!=freeze['test_sha256']:raise ValueError('Frozen artifacts changed')
 if comp['selected_candidate']!=freeze['selected_candidate'] or comp['comparisons'][comp['selected_candidate']]['threshold']!=freeze['selected_threshold']:raise ValueError('Selection mismatch')
 for name,expected in comp['model_sha256'].items():
  if sha(RUN/'models'/name)!=expected:raise ValueError('Model artifact changed')
 started=RUN/'fresh_test_scoring_started.json'
 started.write_text(json.dumps({'state':'test_scoring_attempt_started','test_sha256':freeze['test_sha256'],'model_selection_sha256':freeze['model_selection_sha256']},indent=2),encoding='utf8')
 names=dev['feature_names'];X=[];y=[];families=[]
 with test.open(encoding='utf8') as f:
  for line in f:
   row=json.loads(line);features=row['features']
   if set(features)!=set(names):raise ValueError('Feature mismatch')
   X.append([float(features[n]) for n in names]);y.append(row['label']);families.append(row['source_family'])
 X=np.asarray(X,dtype='float64');y=np.asarray(y,dtype='int8');families=np.asarray(families)
 if len(y)!=freeze['test_rows'] or set(y)!={0,1} or not np.isfinite(X).all():raise ValueError('Invalid test rows')
 selected=comp['selected_candidate'];parts={}
 for name in ('random_forest','xgboost'):
  if selected==name or selected.startswith('hybrid_'):
   model=joblib.load(RUN/'models'/(name+'.pkl'));parts[name]=model.predict_proba(X)[:,1]
 if selected=='dnn' or selected.startswith('hybrid_'):
  scaler=joblib.load(RUN/'models/dnn_scaler.pkl');dnn=tf.keras.models.load_model(str(RUN/'models/dnn.keras'))
  parts['dnn']=dnn.predict(scaler.transform(X).astype('float32'),batch_size=1024,verbose=0).ravel()
 p=sum(comp['hybrid_weights'][selected][n]*parts[n] for n in parts) if selected.startswith('hybrid_') else parts[selected]
 if not np.isfinite(p).all():raise ValueError('Invalid test scores')
 threshold=freeze['selected_threshold'];pred=(p>=threshold).astype('int8');tn,fp,fn,tp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
 family={}
 for name in sorted(set(families)):
  mask=families==name;family[str(name)]={'rows':int(mask.sum()),'predicted_attack':int(np.sum(pred[mask]))}
 result={'state':'one_time_fresh_scenario_evaluation_complete','selected_candidate':selected,'threshold':threshold,
  'test_freeze_sha256':sha(freeze_file),'model_selection_sha256':sha(comp_file),'rows':len(y),
  'accuracy':float(accuracy_score(y,pred)),'balanced_accuracy':float(balanced_accuracy_score(y,pred)),
  'attack_precision':float(precision_score(y,pred,zero_division=0)),'attack_recall':float(recall_score(y,pred,zero_division=0)),
  'macro_f1':float(f1_score(y,pred,average='macro',zero_division=0)),'false_positive_rate':fp/(fp+tn),
  'confusion_matrix':{'tn':tn,'fp':fp,'fn':fn,'tp':tp},'by_source_family':family,
  'test_consumed':True,'production_approved':False,'independent_ground_truth_verified':False,
  'limitations':freeze['limitations']+['This is a narrow source-corresponded scenario, not operational validation.',
   'The test has now been scored and cannot be reused as untouched final data after development.']}
 result_path.write_text(json.dumps(result,indent=2),encoding='utf8');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
