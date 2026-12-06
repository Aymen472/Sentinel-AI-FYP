"""Compare candidate models on reused development validation only, no test."""
import hashlib,json,os,random,time
from pathlib import Path
os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL','2');os.environ.setdefault('CUDA_VISIBLE_DEVICES','-1');os.environ.setdefault('OMP_NUM_THREADS','3')
import joblib,numpy as np,tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score,balanced_accuracy_score,confusion_matrix,precision_score,recall_score,f1_score,roc_curve
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier

ROOT=Path(__file__).resolve().parent/'runs/genis_expanded_capture_comparison_v3';SEED=42
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def load(name,manifest):
 p=ROOT/(name+'.jsonl');spec=manifest['partitions'][name]
 if sha(p)!=spec['sha256']:raise ValueError('Split hash mismatch')
 names=manifest['feature_names'];rows=[];y=[];families=[]
 with p.open(encoding='utf8') as f:
  for line in f:
   r=json.loads(line);v=r['features']
   if set(v)!=set(names):raise ValueError('Feature contract mismatch')
   rows.append([float(v[n]) for n in names]);y.append(r['label']);families.append(r['source_family'])
 X=np.asarray(rows,dtype='float64');y=np.asarray(y,dtype='int8')
 if len(y)!=spec['rows'] or set(y)!={0,1} or not np.isfinite(X).all():raise ValueError('Invalid rows')
 return X,y,np.asarray(families)
def measure(y,p,t):
 pred=(p>=t).astype('int8');tn,fp,fn,tp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
 return {'rows':len(y),'accuracy':float(accuracy_score(y,pred)),'balanced_accuracy':float(balanced_accuracy_score(y,pred)),
  'attack_precision':float(precision_score(y,pred,zero_division=0)),'attack_recall':float(recall_score(y,pred,zero_division=0)),
  'macro_f1':float(f1_score(y,pred,average='macro',zero_division=0)),'false_positive_rate':fp/(fp+tn),
  'confusion_matrix':{'tn':tn,'fp':fp,'fn':fn,'tp':tp}}
def choose(y,p):
 fpr,tpr,t=roc_curve(y,p);possible=np.flatnonzero(np.isfinite(t)&(fpr<=.05))
 if not len(possible):raise ValueError('No feasible threshold')
 i=max(possible,key=lambda k:(tpr[k],-fpr[k],t[k]));return float(t[i])
def main():
 f=ROOT/'development_freeze.json';freeze=json.loads(f.read_text(encoding='utf8'));freeze_hash=sha(f)
 if freeze['state']!='frozen_expanded_development_only_source_labels':raise ValueError('Wrong development freeze')
 models=ROOT/'models';result_path=ROOT/'validation_comparison.json'
 if models.exists() or result_path.exists():raise FileExistsError('Refusing overwrite')
 models.mkdir();start=time.monotonic()
 try:
  random.seed(SEED);np.random.seed(SEED);tf.keras.utils.set_random_seed(SEED)
  tf.config.threading.set_intra_op_parallelism_threads(3);tf.config.threading.set_inter_op_parallelism_threads(2)
  print('Loading development training and reused validation...',flush=True)
  X,y,_=load('train',freeze);V,vy,families=load('validation',freeze)
  if sha(f)!=freeze_hash:raise ValueError('Freeze changed')
  probabilities={};paths=[]
  print('Training Random Forest...',flush=True)
  rf=RandomForestClassifier(n_estimators=120,class_weight='balanced',random_state=SEED,n_jobs=3);rf.fit(X,y)
  probabilities['random_forest']=rf.predict_proba(V)[:,1];joblib.dump(rf,models/'random_forest.pkl');paths.append('random_forest.pkl')
  print('Training XGBoost...',flush=True)
  xgb=XGBClassifier(n_estimators=180,max_depth=6,learning_rate=.08,subsample=.9,colsample_bytree=.9,
   scale_pos_weight=float((y==0).sum()/(y==1).sum()),objective='binary:logistic',eval_metric='logloss',tree_method='hist',n_jobs=3,random_state=SEED)
  xgb.fit(X,y);probabilities['xgboost']=xgb.predict_proba(V)[:,1];joblib.dump(xgb,models/'xgboost.pkl');paths.append('xgboost.pkl')
  print('Training neural network...',flush=True)
  scaler=StandardScaler();Xt=scaler.fit_transform(X).astype('float32');Vt=scaler.transform(V).astype('float32');joblib.dump(scaler,models/'dnn_scaler.pkl');paths.append('dnn_scaler.pkl')
  classes=np.unique(y);w=compute_class_weight(class_weight='balanced',classes=classes,y=y)
  dnn=tf.keras.Sequential([tf.keras.layers.Input(shape=(79,)),tf.keras.layers.Dense(128,activation='relu'),tf.keras.layers.Dropout(.25),
   tf.keras.layers.Dense(64,activation='relu'),tf.keras.layers.Dropout(.2),tf.keras.layers.Dense(1,activation='sigmoid')])
  dnn.compile(optimizer=tf.keras.optimizers.Adam(.001),loss='binary_crossentropy')
  dnn.fit(Xt,y,validation_data=(Vt,vy),epochs=20,batch_size=512,class_weight={int(k):float(v) for k,v in zip(classes,w)},
   callbacks=[tf.keras.callbacks.EarlyStopping(monitor='val_loss',patience=4,restore_best_weights=True)],verbose=0)
  dnn.save(str(models/'dnn.keras'));paths.append('dnn.keras');probabilities['dnn']=dnn.predict(Vt,batch_size=1024,verbose=0).ravel()
  weights={'hybrid_2_3_5':{'random_forest':.2,'xgboost':.3,'dnn':.5},'hybrid_4_4_2':{'random_forest':.4,'xgboost':.4,'dnn':.2},
           'hybrid_1_7_2':{'random_forest':.1,'xgboost':.7,'dnn':.2}}
  for name,w in weights.items():probabilities[name]=sum(w[k]*probabilities[k] for k in w)
  comparisons={}
  for name,p in probabilities.items():
   if not np.isfinite(p).all():raise ValueError('Nonfinite scores')
   t=choose(vy,p);metrics=measure(vy,p,t);per_family={}
   for family in sorted(set(families)):
    mask=families==family;per_family[str(family)]={'rows':int(mask.sum()),'predicted_attack':int(np.sum(p[mask]>=t))}
   comparisons[name]={'threshold':t,'validation':metrics,'family_predictions':per_family}
  winner=max(comparisons,key=lambda n:(comparisons[n]['validation']['attack_recall'],-comparisons[n]['validation']['false_positive_rate'],comparisons[n]['validation']['macro_f1']))
  report={'state':'interim_development_comparison_complete_no_fresh_test','measurement_contract':freeze['contract'],'feature_names':freeze['feature_names'],
   'predeclared_candidates':list(probabilities),'hybrid_weights':weights,'selection':'maximize validation attack recall under FPR <=5%; tie lower FPR then macro F1',
   'selected_candidate':winner,'comparisons':comparisons,'model_sha256':{x:sha(models/x) for x in paths},
   'development_freeze_sha256':freeze_hash,'training_code_sha256':sha(Path(__file__)),'elapsed_seconds':round(time.monotonic()-start,2),
   'fresh_test_scored':False,'selected_for_production':False,'source_labels_independently_verified':False,
   'limitations':freeze['limitations']+['Validation was used to select models and operating thresholds; numbers are not final generalization estimates.',
    'The source-based labels and common testbed do not establish verified live-world accuracy.']}
  result_path.write_text(json.dumps(report,indent=2),encoding='utf8')
  print(json.dumps({'state':report['state'],'selected_candidate':winner,'validation':comparisons[winner]['validation'],'elapsed_seconds':report['elapsed_seconds']},indent=2),flush=True)
 except Exception as e:
  (ROOT/'TRAINING_FAILED.json').write_text(json.dumps({'state':'failed','error':str(e)},indent=2));raise
if __name__=='__main__':main()
