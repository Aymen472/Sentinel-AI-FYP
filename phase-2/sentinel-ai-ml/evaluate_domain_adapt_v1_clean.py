"""Rescore frozen candidate after excluding repeated CSV headers; no fitting or threshold changes."""
import json
from pathlib import Path
import joblib
import pandas as pd
import tensorflow as tf
import train_cicids_domain_adapt_v1 as m

out=m.RUN/'reports'
report=json.loads((out/'domain_adaptation_results.json').read_text(encoding='utf-8'))
config=json.loads((m.MODELS/'domain_adapt_config.json').read_text(encoding='utf-8'))
f=config['features']; aliases=m.load_feature_map()
d17=pd.read_csv(m.TRAIN_2017,low_memory=False); d17.columns=d17.columns.str.strip()
X17=m.clean_features(d17,f); y17=(d17['Label'].astype(str).str.strip()!='BENIGN').astype('int8').to_numpy()
X18,y18,_=m.sample_training_2018(f,aliases)
import numpy as np
X,y,_,_=m.remove_duplicate_signatures(pd.concat([X17,X18],ignore_index=True),np.concatenate([y17,y18]))
train=set(pd.util.hash_pandas_object(X.astype('float64'),index=False).tolist())
excluded=set(train); validation_headers=0
for chunk in pd.read_csv(m.VALIDATION_2018,chunksize=m.CHUNK,low_memory=False):
 validation_headers+=int((chunk['Label'].astype(str).str.strip().str.lower()=='label').sum())
 Xv,_,_=m.canonical_external(chunk,f,aliases)
 excluded.update(pd.util.hash_pandas_object(Xv.astype('float64'),index=False).tolist())
if validation_headers:
 raise RuntimeError('Validation had repeated headers too; original validation selection requires a separate documented audit.')
headers=0
for chunk in pd.read_csv(m.TEST_2018,usecols=['Label'],chunksize=m.CHUNK):
 headers+=int((chunk['Label'].astype(str).str.strip().str.lower()=='label').sum())
models={n:joblib.load(m.MODELS/(n+'.pkl')) for n in ('random_forest','xgboost')}
models['dnn']=tf.keras.models.load_model(m.MODELS/'dnn.keras')
scaler=joblib.load(m.MODELS/'dnn_scaler.pkl')
y,s,cats,detected,novel=m.stream_probabilities(m.TEST_2018,f,aliases,models,scaler,config['weights'],config['threshold'],excluded)
t=m.metrics(y,s,config['threshold'])
t['label_counts']={'BENIGN':int((y==0).sum()),'ATTACK':int((y==1).sum())}
t['attack_category_recall']={k:{'support':v,'detected':detected[k],'recall':detected[k]/v} for k,v in cats.items()}
t['file_sha256']=report['untouched_test']['metrics']['file_sha256']
report['untouched_test']['metrics']=t
report['untouched_test']['targets']={'accuracy_at_least_0_92_met':t['accuracy']>=.92,'fpr_below_0_05_met':t['false_positive_rate']<.05}
report['conservative_operating_point']['test_metrics']=m.metrics(y,s,config['conservative_threshold'])
report['overlap_audit']['test_rows_matching_training_or_validation']=int((~novel).sum())
report['overlap_audit']['test_novel_signature_rows']=int(novel.sum())
report['overlap_audit']['test_novel_signature_metrics']=m.metrics(y[novel],s[novel],config['threshold'])
report['overlap_audit']['test_novel_signature_conservative_metrics']=m.metrics(y[novel],s[novel],config['conservative_threshold'])
report['data_correction']={'test_repeated_header_rows_removed':headers,'validation_repeated_header_rows':validation_headers,'method':'Exclude rows whose stripped Label equals Label. Reload the saved model and thresholds; no fitting, selection or tuning.','frozen_config_sha256':m.sha256_file(m.MODELS/'domain_adapt_config.json')}
report['test_reuse_boundary']='March 1 has now been evaluated; any further development informed by this report requires another untouched final test.'
p=out/'domain_adaptation_results_corrected.json'; p.write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'clean_test':t,'conservative_test':report['conservative_operating_point']['test_metrics'],'overlap':report['overlap_audit'],'correction':report['data_correction']},indent=2))
