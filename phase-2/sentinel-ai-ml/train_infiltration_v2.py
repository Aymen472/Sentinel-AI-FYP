"""Predeclared development-block split and held-out Feb 28 evaluation."""
import hashlib
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier
import train_cicids_domain_adapt_v1 as base

ROOT = Path(__file__).resolve().parent
RUN = ROOT / 'runs' / 'infiltration_v2b'
TEST = ROOT / 'data/cse_infiltration_v2/reserved_test/Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv'
SOURCES = [base.TRAIN_2017, base.VALIDATION_2018, base.TRAIN_2018, base.TEST_2018]
SEED = 731
CHUNK = 25000


def fingerprint(X):
    return pd.util.hash_pandas_object(X.astype('float64'), index=False).to_numpy()


def clean(chunk, features, aliases, native=False):
    chunk.columns = chunk.columns.str.strip()
    label = chunk['Label'].astype(str).str.strip()
    header = label.str.lower().eq('label')
    chunk = chunk.loc[~header].copy()
    label = label.loc[~header]
    if label.str.lower().isin(['', 'nan', 'none']).any():
        raise ValueError('Missing labels')
    if native:
        X = base.clean_features(chunk, features)
    else:
        X, _, _ = base.canonical_external(chunk, features, aliases)
    return chunk, X, label.to_numpy(), int(header.sum())


def block_plan(path):
    d=pd.read_csv(path,usecols=['Timestamp','Label'],low_memory=False)
    d['Label']=d['Label'].astype(str).str.strip()
    d=d[d.Label.str.lower()!='label'].copy()
    ts=pd.to_datetime(d.Timestamp.astype(str).str.strip(),dayfirst=True,errors='coerce')
    if ts.isna().any(): raise ValueError('Invalid development timestamp')
    d['block']=path.name+'|'+ts.dt.floor('30min').astype(str)
    table=pd.crosstab(d.block,d.Label)
    totals=table.sum(axis=0)
    candidates=[]
    for seed in range(SEED,SEED+200):
        decisions={key:(int(hashlib.sha256((str(seed)+'|'+key).encode()).hexdigest()[:8],16)%5==0) for key in table.index}
        mask=np.array([decisions[k] for k in table.index]); val=table.loc[mask].sum(axis=0)
        fraction=val.sum()/totals.sum()
        if not .10<=fraction<=.35: continue
        if 'Infilteration' in table.columns:
            if not .10<=val['Infilteration']/totals['Infilteration']<=.40: continue
        both=sum(int(val[label]>=min(20,max(1,int(totals[label]*.1))) and totals[label]-val[label]>=min(20,max(1,int(totals[label]*.1)))) for label in table.columns)
        train_coverage=int(((totals-val)>0).sum())
        rank=(train_coverage,both,-abs(fraction-.2),-seed)
        candidates.append((rank,decisions,seed,val))
    if not candidates: raise ValueError(f'No suitable whole-block split for {path.name}')
    _,decisions,seed,val=max(candidates,key=lambda x:x[0])
    return decisions, {'chosen_seed':seed,'selection':'Select from 200 deterministic seeds using development labels only: maximize training-family coverage, then coverage in both partitions, then closeness to 20% validation rows; require 10-40% of March 1 Infiltration in validation. No model or final-test scores used.', 'validation_raw_family_counts':{k:int(v) for k,v in val.items()},'block_assignments':decisions}



def partition(features, aliases):
    tr_x, tr_y, tr_labels, va_x, va_y, va_labels = [], [], [], [], [], []
    audit = []
    for source_id, path in enumerate(SOURCES):
        header_rows = 0; source_rows = 0; blocks, plan = block_plan(path); counts = {}
        for i, raw in enumerate(pd.read_csv(path, chunksize=CHUNK, low_memory=False)):
            source_rows += len(raw)
            raw, X, labels, removed = clean(raw, features, aliases, source_id == 0)
            header_rows += removed
            ts = pd.to_datetime(raw['Timestamp'].astype(str).str.strip(), dayfirst=True, errors='coerce')
            if ts.isna().any():
                raise ValueError(f'Invalid timestamps in development source {path.name}')
            keys = path.name + '|' + ts.dt.floor('30min').astype(str)
            val = keys.map(blocks).to_numpy(dtype=bool)
            y = (np.char.lower(labels.astype(str)) != 'benign').astype('int8')
            if val.any():
                va_x.append(X.iloc[val].reset_index(drop=True)); va_y.append(y[val]); va_labels.append(labels[val])
            rng = np.random.default_rng(SEED + source_id*10000+i)
            selected = []
            for family in np.unique(labels[~val]):
                idx = np.flatnonzero((~val) & (labels == family))
                cap = len(idx) if source_id == 0 else min(3000, len(idx))
                selected.extend(rng.choice(idx,cap,replace=False).tolist())
            selected = np.array(sorted(selected), dtype=int)
            if len(selected):
                tr_x.append(X.iloc[selected].reset_index(drop=True)); tr_y.append(y[selected]); tr_labels.append(labels[selected])
            for name,n in pd.Series(labels).value_counts().items(): counts[name] = counts.get(name,0)+int(n)
        audit.append({'file':str(path.relative_to(ROOT)), 'source_rows':source_rows,'repeated_headers_removed':header_rows,
                      'label_counts':counts,'blocks':len(blocks),'validation_blocks':sum(blocks.values()),'split_plan':plan})
        print('Prepared development source:',path.name,flush=True)
    X=pd.concat(tr_x,ignore_index=True); y=np.concatenate(tr_y); labels=np.concatenate(tr_labels)
    V=pd.concat(va_x,ignore_index=True); vy=np.concatenate(va_y); vl=np.concatenate(va_labels)
    sig=fingerprint(X)
    conflicts=pd.DataFrame({'s':sig,'y':y}).groupby('s')['y'].nunique()
    bad=set(conflicts[conflicts>1].index.tolist())
    keep=~pd.Series(sig).isin(bad).to_numpy()
    conflict_rows=int((~keep).sum())
    X=X.iloc[keep].reset_index(drop=True); y=y[keep]; labels=labels[keep]; sig=sig[keep]
    _,first=np.unique(sig,return_index=True); first=np.sort(first)
    duplicate_rows=len(y)-len(first)
    X=X.iloc[first].reset_index(drop=True); y=y[first]; labels=labels[first]; sig=sig[first]
    vs=fingerprint(V); keep=~pd.Series(vs).isin(set(sig)).to_numpy()
    overlap=int((~keep).sum()); V=V.iloc[keep].reset_index(drop=True); vy=vy[keep]; vl=vl[keep]; vs=vs[keep]
    if int((vl=='Infilteration').sum())<100:
        raise ValueError('Insufficient validation Infiltration support after overlap exclusion')
    details={'sources':audit,'training_rows':len(y),'validation_rows':len(vy),'training_family_counts':pd.Series(labels).value_counts().to_dict(),
             'validation_family_counts':pd.Series(vl).value_counts().to_dict(),'training_conflicting_signature_rows_removed':conflict_rows,
             'training_duplicates_removed':duplicate_rows,'validation_training_overlap_rows_removed':overlap}
    return X,y,V,vy,vl,set(sig)|set(vs),details


def choose(y, score):
    if not np.isfinite(score).all(): raise ValueError('Nonfinite model probabilities')
    order=np.argsort(-score,kind='stable'); s=score[order]; ys=y[order]
    ends=np.r_[np.flatnonzero(s[:-1] != s[1:]),len(s)-1]
    tp=np.cumsum(ys)[ends].astype(float); fp=ends+1-tp
    pos=float(y.sum()); neg=float(len(y)-pos)
    if pos==0 or neg==0: raise ValueError('Validation needs both classes')
    fn=pos-tp; tn=neg-fp
    macro=.5*(2*tp/np.maximum(1,2*tp+fp+fn)+2*tn/np.maximum(1,2*tn+fp+fn))
    fpr=fp/neg; recall=tp/pos
    eligible=np.flatnonzero(fpr<.05)
    if not len(eligible): return float(np.nextafter(s[0],np.inf)), {'macro_f1':neg/(2*neg+pos),'attack_recall':0.,'false_positive_rate':0.}
    j=eligible[np.lexsort((-fpr[eligible],recall[eligible],macro[eligible]))[-1]]
    return float(s[ends[j]]), {'macro_f1':float(macro[j]),'attack_recall':float(recall[j]),'false_positive_rate':float(fpr[j])}


def dnn_input(X):
    a=X.to_numpy(dtype='float64'); return np.sign(a)*np.log1p(np.abs(a))


def probs(models,scaler,X):
    p={'rf':models['rf'].predict_proba(X)[:,1], 'xgb':models['xgb'].predict_proba(X)[:,1],
       'dnn':models['dnn'].predict(scaler.transform(dnn_input(X)).astype('float32'),batch_size=2048,verbose=0).ravel()}
    if not all(np.isfinite(v).all() for v in p.values()): raise ValueError('Nonfinite scoring output')
    return p


def main():
    if RUN.exists(): raise FileExistsError(f'Preserve previous run: {RUN}')
    features=[f for f in joblib.load(ROOT/'runs/cicids_hybrid_v4/models/hybrid_config.pkl')['feature_columns'] if f!='Source Port']
    aliases=base.load_feature_map()
    X,y,V,vy,vl,excluded,audit=partition(features,aliases)
    RUN.mkdir(parents=True)
    (RUN/'development_audit.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
    print('Training rows:',len(y),'validation rows:',len(vy),flush=True)
    models={'rf':RandomForestClassifier(n_estimators=200,class_weight='balanced',random_state=SEED,n_jobs=4),
            'xgb':XGBClassifier(n_estimators=250,max_depth=8,learning_rate=.06,subsample=.9,colsample_bytree=.9,tree_method='hist',objective='binary:logistic',eval_metric='logloss',random_state=SEED,n_jobs=4)}
    for name,model in models.items():
        print('Fitting',name,flush=True); model.fit(X,y); joblib.dump(model,RUN/(name+'.pkl'))
    scaler=StandardScaler(); Z=scaler.fit_transform(dnn_input(X)).astype('float32'); ZV=scaler.transform(dnn_input(V)).astype('float32')
    tf.keras.utils.set_random_seed(SEED)
    dnn=tf.keras.Sequential([tf.keras.layers.Input(shape=(len(features),)),tf.keras.layers.Dense(128,activation='relu'),tf.keras.layers.BatchNormalization(),tf.keras.layers.Dropout(.3),tf.keras.layers.Dense(64,activation='relu'),tf.keras.layers.Dropout(.2),tf.keras.layers.Dense(1,activation='sigmoid')])
    dnn.compile(optimizer=tf.keras.optimizers.Adam(.001),loss='binary_crossentropy')
    classes=np.unique(y); cw=compute_class_weight(class_weight='balanced',classes=classes,y=y)
    print('Fitting DNN with signed-log inputs...',flush=True)
    dnn.fit(Z,y,validation_data=(ZV,vy),epochs=30,batch_size=512,class_weight={int(k):float(v) for k,v in zip(classes,cw)},callbacks=[tf.keras.callbacks.EarlyStopping(monitor='val_loss',patience=4,restore_best_weights=True)],verbose=0)
    models['dnn']=dnn; dnn.save(RUN/'dnn.keras'); joblib.dump(scaler,RUN/'dnn_scaler.pkl')
    pv=probs(models,scaler,V); del Z,ZV
    candidates=[]; singles={}
    for rf in range(11):
        for xgb in range(11-rf):
            w={'rf':rf/10,'xgb':xgb/10,'dnn':(10-rf-xgb)/10}
            score=sum(w[n]*pv[n] for n in w); th,m=choose(vy,score)
            row={'weights':w,'threshold':th,'selection_metrics':m}; candidates.append(row)
            for n in w:
                if w[n]==1: singles[n]=row
        print('Validation weight grid completed RF weight',rf/10,flush=True)
    best=max(candidates,key=lambda c:(c['selection_metrics']['macro_f1'],c['selection_metrics']['attack_recall'],-c['selection_metrics']['false_positive_rate']))
    score=sum(best['weights'][n]*pv[n] for n in pv)
    normal=np.sort(score[vy==0]); conservative=float(np.nextafter(normal[len(normal)-int(.001*len(normal))-1],np.inf))
    config={'features':features,'dnn_transform':'signed log1p then training-fitted StandardScaler','selected':best,'single_models':singles,'strict_threshold':conservative,'selection':'validation macro F1 under FPR<5%; singles permitted','final_test':str(TEST.relative_to(ROOT))}
    (RUN/'frozen_config.json').write_text(json.dumps(config,indent=2),encoding='utf-8')
    (RUN/'validation_candidates.json').write_text(json.dumps(candidates,indent=2),encoding='utf-8')
    print('Config frozen:',json.dumps(best),flush=True)
    base.wait_for_download(TEST)
    if TEST.stat().st_size!=209249758: raise ValueError('Incorrect test size')
    ys=[]; labels=[]; novelty=[]; allp={n:[] for n in pv}; headers=0; raw_count=0
    for raw in pd.read_csv(TEST,chunksize=CHUNK,low_memory=False):
        raw_count+=len(raw); _,Xt,l,h=clean(raw,features,aliases); headers+=h
        yt=(np.char.lower(l.astype(str))!='benign').astype('int8')
        p=probs(models,scaler,Xt)
        for n in p: allp[n].append(p[n])
        ys.append(yt); labels.append(l); novelty.append(~pd.Series(fingerprint(Xt)).isin(excluded).to_numpy())
        if raw_count%100000==0: print('Final test scored:',raw_count,flush=True)
    yt=np.concatenate(ys); labels=np.concatenate(labels); novel=np.concatenate(novelty); pt={n:np.concatenate(a) for n,a in allp.items()}
    st=sum(best['weights'][n]*pt[n] for n in pt); th=best['threshold']
    primary=base.metrics(yt,st,th); strict=base.metrics(yt,st,conservative)
    family={}
    for label in np.unique(labels):
        mask=labels==label; family[label]={'rows':int(mask.sum()),'flagged':int((st[mask]>=th).sum()),'flag_rate':float((st[mask]>=th).mean())}
    report={'protocol_file':'reports/infiltration_v2_protocol.json','development_audit':audit,'config':config,
            'validation_metrics':base.metrics(vy,score,th),'test_primary':primary,'test_strict':strict,
            'test_single_models':{n:base.metrics(yt,pt[n],singles[n]['threshold']) for n in singles},
            'test_prior_signature_overlap_rows':int((~novel).sum()),'test_novel_signature_metrics':base.metrics(yt[novel],st[novel],th) if novel.any() else None,
            'test_labels':family,'test_raw_rows':raw_count,'test_headers_removed':headers,
            'test_sha256':base.sha256_file(TEST),'frozen_config_sha256':base.sha256_file(RUN/'frozen_config.json'),
            'targets_met':{'accuracy_min_92':primary['accuracy']>=.92,'fpr_below_5':primary['false_positive_rate']<.05},
            'active_model_changed':False,'limitations':['retrospective separate-day test within same benchmark, not forward-time or enterprise validation','processed timestamps lack session identity; signature overlap excluded additionally','test now consumed; no subsequent test-directed tuning may be called independent']}
    (RUN/'results.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'selected':best,'test_primary':primary,'test_strict':strict,'test_labels':family,'targets':report['targets_met']},indent=2),flush=True)


if __name__=='__main__': main()
