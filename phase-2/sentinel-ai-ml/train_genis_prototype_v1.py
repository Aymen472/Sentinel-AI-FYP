"""Fit a transparent binary RF/XGBoost/DNN prototype on frozen GeNIS splits.

This is a source-labelled research prototype, not a verified release. Test
scores are computed once only after models, weights and threshold are saved.
"""
import hashlib,json,os,random,time
from pathlib import Path
os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL','2')
os.environ.setdefault('CUDA_VISIBLE_DEVICES','-1')
os.environ.setdefault('OMP_NUM_THREADS','3')
import joblib
import numpy as np
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix,roc_curve,accuracy_score,balanced_accuracy_score,precision_score,recall_score,f1_score
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier

BASE=Path(__file__).resolve().parent
RUN=BASE/'runs/genis_candidate_prototype_v1'
SEED=42
WEIGHTS={'random_forest':0.2,'xgboost':0.3,'dnn':0.5}

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def read_split(name,freeze):
 path=RUN/(name+'.jsonl');spec=freeze['partitions'][name]
 if sha(path)!=spec['sha256']:raise ValueError(name+' partition checksum mismatch')
 names=freeze['feature_names'];rows=[];labels=[];families=[]
 with path.open(encoding='utf8') as f:
  for line in f:
   r=json.loads(line);features=r['features']
   if set(features)!=set(names):raise ValueError('Feature names mismatch')
   rows.append([float(features[n]) for n in names]);labels.append(int(r['label']));families.append(r['source_family'])
 X=np.asarray(rows,dtype=np.float64);y=np.asarray(labels,dtype=np.int8)
 if len(y)!=spec['rows'] or not np.isfinite(X).all() or set(y)!={0,1}:raise ValueError('Invalid split')
 return X,y,np.asarray(families)

def metrics(y,p,threshold):
 pred=(p>=threshold).astype(np.int8);tn,fp,fn,tp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
 return {'rows':len(y),'accuracy':float(accuracy_score(y,pred)),'balanced_accuracy':float(balanced_accuracy_score(y,pred)),
   'attack_precision':float(precision_score(y,pred,zero_division=0)),'attack_recall':float(recall_score(y,pred,zero_division=0)),
   'macro_f1':float(f1_score(y,pred,average='macro',zero_division=0)),'false_positive_rate':fp/(fp+tn),
   'confusion_matrix':{'tn':tn,'fp':fp,'fn':fn,'tp':tp}}

def main():
 freeze_file=RUN/'partition_freeze.json'
 if not freeze_file.exists():raise RuntimeError('Frozen prototype partition manifest missing')
 freeze_hash=sha(freeze_file);freeze=json.loads(freeze_file.read_text(encoding='utf8'))
 if freeze['state']!='frozen_prototype_experiment_only' or len(freeze['feature_names'])!=79:raise ValueError('Wrong partition contract')
 if (RUN/'models').exists() or (RUN/'fit_failure.json').exists():raise FileExistsError('Refusing to overwrite a previous attempt')
 model_dir=RUN/'models';model_dir.mkdir();started=time.monotonic()
 try:
  random.seed(SEED);np.random.seed(SEED);tf.keras.utils.set_random_seed(SEED)
  tf.config.threading.set_intra_op_parallelism_threads(3);tf.config.threading.set_inter_op_parallelism_threads(2)
  print('Loading frozen training and validation partitions...',flush=True)
  Xtr,ytr,_=read_split('train',freeze);Xv,yv,_=read_split('validation',freeze)
  if sha(freeze_file)!=freeze_hash:raise ValueError('Freeze manifest changed')
  print('Training Random Forest...',flush=True)
  rf=RandomForestClassifier(n_estimators=120,class_weight='balanced',random_state=SEED,n_jobs=3)
  rf.fit(Xtr,ytr);joblib.dump(rf,model_dir/'random_forest.pkl')
  print('Training XGBoost...',flush=True)
  xgb=XGBClassifier(n_estimators=160,max_depth=6,learning_rate=.08,subsample=.9,colsample_bytree=.9,
    objective='binary:logistic',eval_metric='logloss',tree_method='hist',n_jobs=3,random_state=SEED)
  xgb.fit(Xtr,ytr);joblib.dump(xgb,model_dir/'xgboost.pkl')
  print('Training DNN...',flush=True)
  scaler=StandardScaler();train_scaled=scaler.fit_transform(Xtr).astype('float32');val_scaled=scaler.transform(Xv).astype('float32')
  joblib.dump(scaler,model_dir/'dnn_scaler.pkl')
  classes=np.unique(ytr);w=compute_class_weight(class_weight='balanced',classes=classes,y=ytr)
  dnn=tf.keras.Sequential([tf.keras.layers.Input(shape=(79,)),tf.keras.layers.Dense(128,activation='relu'),
     tf.keras.layers.Dropout(.25),tf.keras.layers.Dense(64,activation='relu'),tf.keras.layers.Dropout(.2),tf.keras.layers.Dense(1,activation='sigmoid')])
  dnn.compile(optimizer=tf.keras.optimizers.Adam(.001),loss='binary_crossentropy')
  dnn.fit(train_scaled,ytr,validation_data=(val_scaled,yv),epochs=20,batch_size=512,
    class_weight={int(k):float(v) for k,v in zip(classes,w)},
    callbacks=[tf.keras.callbacks.EarlyStopping(monitor='val_loss',patience=4,restore_best_weights=True)],verbose=0)
  dnn.save(str(model_dir/'dnn.keras'))
  val_prob=WEIGHTS['random_forest']*rf.predict_proba(Xv)[:,1]+WEIGHTS['xgboost']*xgb.predict_proba(Xv)[:,1]+WEIGHTS['dnn']*dnn.predict(val_scaled,batch_size=1024,verbose=0).ravel()
  if not np.isfinite(val_prob).all():raise ValueError('Nonfinite validation probabilities')
  fpr,tpr,thresholds=roc_curve(yv,val_prob);feasible=np.flatnonzero(np.isfinite(thresholds)&(fpr<=.05))
  if len(feasible)==0:raise ValueError('No finite threshold meets validation FPR constraint')
  idx=max(feasible,key=lambda i:(tpr[i],-fpr[i],thresholds[i]));threshold=float(thresholds[idx])
  files=['random_forest.pkl','xgboost.pkl','dnn_scaler.pkl','dnn.keras']
  config={'state':'prototype_models_and_operating_point_frozen','candidate_contract':freeze['contract'],
   'feature_names':freeze['feature_names'],'weights':WEIGHTS,'threshold':threshold,'threshold_method':'max validation recall with validation FPR <= 5%, ties prefer lower FPR then higher threshold',
   'validation':metrics(yv,val_prob,threshold),'partition_manifest_sha256':sha(freeze_file),
   'model_sha256':{n:sha(model_dir/n) for n in files},'training_code_sha256':sha(Path(__file__)),
   'source_labels_verified':False,'production_approved':False,'test_scored_before_freeze':False}
  config_path=RUN/'model_freeze.json';config_path.write_text(json.dumps(config,indent=2),encoding='utf8')
  print('Models and threshold frozen; evaluating reserved scenario once...',flush=True)
  Xt,yt,families=read_split('test',freeze)
  if sha(freeze_file)!=config['partition_manifest_sha256'] or any(sha(model_dir/n)!=v for n,v in config['model_sha256'].items()):raise ValueError('Frozen artifacts changed')
  pt=WEIGHTS['random_forest']*rf.predict_proba(Xt)[:,1]+WEIGHTS['xgboost']*xgb.predict_proba(Xt)[:,1]+WEIGHTS['dnn']*dnn.predict(scaler.transform(Xt).astype('float32'),batch_size=1024,verbose=0).ravel()
  if not np.isfinite(pt).all():raise ValueError('Nonfinite test probabilities')
  family={}
  for name in sorted(set(families)):
   mask=families==name
   family[str(name)]={'rows':int(mask.sum()),'predicted_attack':int(np.sum(pt[mask]>=threshold))}
  report={'state':'prototype_training_and_single_heldout_scenario_evaluation_complete',
    'partition_manifest_sha256':config['partition_manifest_sha256'],'model_freeze_sha256':sha(config_path),
    'validation':config['validation'],'heldout_scenario':metrics(yt,pt,threshold),'heldout_source_families':family,
    'elapsed_seconds':round(time.monotonic()-started,2),'production_approved':False,'global_verified_release_gate_passed':False,
    'limitations':freeze['limitations']+['Model scores and thresholds are not calibrated probabilities.','Test is held out by capture within the same CyberRange, not independent external validation.']}
  (RUN/'prototype_results.json').write_text(json.dumps(report,indent=2),encoding='utf8')
  print(json.dumps({'state':report['state'],'validation':report['validation'],'heldout_scenario':report['heldout_scenario'],'elapsed_seconds':report['elapsed_seconds']},indent=2),flush=True)
 except Exception as e:
  (RUN/'fit_failure.json').write_text(json.dumps({'state':'failed','error':str(e)},indent=2),encoding='utf8');raise
if __name__=='__main__':main()
