"""Development-only Bot/Hulk improvement; never score previous test rows.

Run once. Preserves operational v2 results and all production artifacts.
"""
import json
import time
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
import evaluate_cicids_operational as base

ROOT=Path(__file__).resolve().parent
PREVIOUS=ROOT/'runs/cicids_operational_v2'
OUT=ROOT/'runs/cicids_targeted_development_v1'
SEED=20261119
REFERENCE=500000
BUDGET=50


def budget_threshold(labels,scores,days,benign):
    """Lowest feasible cutoff for observed validation negatives, including ties.

    Predict ATTACK for score >= threshold. Flow multiplicities are preserved.
    Strict budget is <50 false-positive flows per 500k benign reference flows.
    """
    cutoff=0.
    for j in range(days.shape[1]):
        mask=(labels==benign)&(days[:,j]>0)
        if not mask.any():continue
        p=scores[mask];weights=days[mask,j]
        order=np.argsort(-p,kind='stable')
        cumulative=np.cumsum(weights[order],dtype=float)
        limit=BUDGET*float(weights.sum())/REFERENCE
        exceed=np.flatnonzero(cumulative>=limit)
        if len(exceed):
            cutoff=max(cutoff,float(np.nextafter(np.float64(p[order[exceed[0]]]),np.inf)))
    return cutoff


def assess(labels,scores,days,names):
    scores=np.asarray(scores,dtype=np.float64)
    threshold=budget_threshold(labels,scores,days,names.index('BENIGN'))
    result=base.metric(labels,scores,days.sum(axis=1),threshold,names)
    recalls=[v['attack_recall'] for n,v in result['families'].items() if n!='BENIGN' and v['support']]
    result['macro_family_recall']=float(np.mean(recalls))
    projected={}
    for j,d in enumerate(base.DATES):
        m=base.metric(labels,scores,days[:,j],threshold,names)
        if m['fpr'] is not None:projected[d]=m['fpr']*REFERENCE
    result.update(threshold=threshold,projected_false_flows_per_reference_day=projected,
                  worst_projected_false_flows_per_reference_day=max(projected.values()),
                  bottleneck_recall=min(result['families'][n]['attack_recall'] for n in ['Bot','DoS Hulk']))
    assert result['worst_projected_false_flows_per_reference_day']<BUDGET
    return result


def main():
    if OUT.exists():raise RuntimeError('Preserve existing run; choose a documented new experiment.')
    OUT.mkdir()
    meta,y,groups,data=base.load();names=meta['classes'];normal=names.index('BENIGN')
    with np.load(PREVIOUS/'known_all_days/split_indices.npz') as saved:
        tr=saved['train'];va=saved['validation']
    # Explicitly do not load the test index array or test probability files.
    assert not np.intersect1d(groups[tr],groups[va]).size
    days=np.load(PREVIOUS/'day_multiplicities.npy',mmap_mode='r')[va]
    rng=np.random.default_rng(SEED);sample=[]
    for c,n in enumerate(names):
        rows=tr[y[tr]==c]
        cap=200000 if n=='BENIGN' else 100000 if n=='DoS Hulk' else 40000
        sample.extend(rng.choice(rows,min(len(rows),cap),replace=False).tolist())
    sample=np.asarray(sample,dtype=np.int64)
    np.save(OUT/'training_indices.npy',sample)
    np.save(OUT/'validation_indices.npy',va)
    base.dump(OUT/'protocol.json',{
        'scope':'Adaptive development on previously used training/validation; NO independent test claim',
        'previous_test_used_to_choose_target_families':True,
        'previous_test_predictions_read_or_rescored':False,
        'seed':SEED,'reference_normal_flows_per_day':REFERENCE,'strict_false_flow_budget':BUDGET,
        'sample_caps':{'BENIGN':200000,'DoS Hulk':100000,'other_families':40000},
        'threshold_selection':'Exact validation-negative order statistic with tied scores excluded using nextafter; minimum cutoff satisfying each day reference budget',
        'score_comparison_dtype':'float64 required before >= cutoff; preserve nextafter tie exclusion for float32 model scores',
        'candidates':['old_rf_exact_cutoff','old_xgb_exact_cutoff','expanded_rf_binary','expanded_xgb_equal_family','expanded_xgb_sqrt_family'],
        'new_model_params':{'rf':'200 trees, balanced binary weights, sqrt features','xgb':'300 trees, depth8, lr.06, hist, subsample/colsample .9'},
        'blend_grid':'Each new XGB with expanded RF, RF share .25/.5/.75',
        'selection':'Require overall recall>=.90, macro family recall>=old XGB validation baseline, Bot and Hulk each >=their old XGB validation recall, and daily FP budget. Rank eligible by minimum(Bot recall,Hulk recall), then macro family recall, then overall recall. If none eligible retain original.',
        'rare_policy':'Retain every available rare training row; no SMOTE; unsupported validation classes explicitly N/A',
        'freeze_split_sha256':base.sha256(PREVIOUS/'known_all_days/split_indices.npz'),
        'training_indices_sha256':base.sha256(OUT/'training_indices.npy'),
        'validation_indices_sha256':base.sha256(OUT/'validation_indices.npy'),
        'script_sha256':base.sha256(Path(__file__)),
        'production_promotion':False,
    })
    base.dump(OUT/'coverage.json',{p:{n:int((y[idx]==c).sum()) for c,n in enumerate(names)} for p,idx in [('sampled_train',sample),('validation',va)]})
    candidates={};scores_by_name={}
    for short,old in [('old_rf_exact_cutoff','rf_binary_weight'),('old_xgb_exact_cutoff','xgb_family_weight')]:
        scores=np.load(PREVIOUS/'known_all_days'/(old+'_validation_scores.npy'))
        candidates[short]=assess(y[va],scores,days,names)
        scores_by_name[short]=scores
    original_selection=json.loads((PREVIOUS/'known_all_days/selection.json').read_text())['selected']
    old_scores=scores_by_name['old_xgb_exact_cutoff']
    original=base.metric(y[va],old_scores,days.sum(axis=1),original_selection['threshold'],names)
    original['macro_family_recall']=original_selection['macro_family_recall']
    X=np.asarray(data[sample],dtype=np.float32);target=(y[sample]!=normal).astype(int)
    for name in ['expanded_rf_binary','expanded_xgb_equal_family','expanded_xgb_sqrt_family']:
        start=time.time();print('Training',name,len(sample),'rows',flush=True)
        if name=='expanded_rf_binary':
            model=RandomForestClassifier(n_estimators=200,class_weight='balanced',max_features='sqrt',random_state=SEED,n_jobs=4)
            model.fit(X,target)
        else:
            model=XGBClassifier(n_estimators=300,max_depth=8,learning_rate=.06,subsample=.9,colsample_bytree=.9,tree_method='hist',objective='binary:logistic',eval_metric='logloss',random_state=SEED,n_jobs=4)
            weights=np.empty(len(sample));attack=np.unique(y[sample][target==1])
            masses={int(c):float(np.sqrt((y[sample]==c).sum())) if name.endswith('sqrt_family') else 1. for c in attack}
            for c in np.unique(y[sample]):
                mask=y[sample]==c
                share=.5 if c==normal else .5*masses[int(c)]/sum(masses.values())
                weights[mask]=len(sample)*share/mask.sum()
            model.fit(X,target,sample_weight=weights)
        joblib.dump(model,OUT/(name+'.pkl'),compress=3)
        scores=base.predict(model,data,va)
        np.save(OUT/(name+'_validation_scores.npy'),scores)
        scores_by_name[name]=scores
        candidates[name]=assess(y[va],scores,days,names)
        candidates[name]['training_seconds']=time.time()-start
        print(name,brief(candidates[name]),flush=True)
    for xgb in ['expanded_xgb_equal_family','expanded_xgb_sqrt_family']:
        for rf_share in [.25,.5,.75]:
            name=xgb+'_rf_'+str(rf_share)
            scores=rf_share*scores_by_name['expanded_rf_binary']+(1-rf_share)*scores_by_name[xgb]
            candidates[name]=assess(y[va],scores,days,names)
            candidates[name]['blend']={'expanded_rf_binary':rf_share,xgb:1-rf_share}
    eligible={n:r for n,r in candidates.items() if r['attack_recall']>=.90 and r['macro_family_recall']>=original['macro_family_recall'] and all(r['families'][f]['attack_recall']>=original['families'][f]['attack_recall'] for f in ['Bot','DoS Hulk'])}
    selected=max(eligible,key=lambda n:(eligible[n]['bottleneck_recall'],eligible[n]['macro_family_recall'],eligible[n]['attack_recall'])) if eligible else None
    results={'scope':'Validation-only development; previous tests not rerun','original_validation':original,'candidates':candidates,'selected_candidate':selected,'selected_validation':candidates.get(selected),'independent_test_pending':True,'deployment_approved':False}
    base.dump(OUT/'results.json',results)
    base.dump(OUT/'artifact_hashes.json',{p.name:base.sha256(p) for p in OUT.glob('*.pkl')})
    lines=['# Targeted Bot / DoS Hulk development','', 'Validation-only adaptive development, not independent confirmation. Previous operational tests remain unchanged; no new test scoring or production promotion. All candidates use the same group-separated training and validation partitions.','', '| Candidate | Overall recall | Bot recall | Hulk recall | Macro family recall | Worst FP / reference day |','|---|---:|---:|---:|---:|---:|']
    for n,r in candidates.items():
        lines.append(f"| {n} | {r['attack_recall']:.2%} | {r['families']['Bot']['attack_recall']:.2%} | {r['families']['DoS Hulk']['attack_recall']:.2%} | {r['macro_family_recall']:.2%} | {r['worst_projected_false_flows_per_reference_day']:.2f} |")
    lines+=['',f'Selected development candidate: **{selected or "none; retain original"}**.','', 'The reference load is 500,000 benign flows/day. False-alarm estimates are validation point estimates, not 24-hour deployment guarantees. Exact validation cutoffs avoid a coarse 0.005 grid skipping useful operating points; this does not guarantee a future-day budget.', '', 'Bot validation support is 394 unique feature vectors. Infiltration has only one validation row, SQL injection three, Heartbleed none. Macro recall is sensitive to these tiny supports. No SMOTE or synthetic test rows were used.', '', 'Next gate: independently collected labeled traffic with compatible verified feature semantics. Previous test failures informed the choice of development priorities, so this candidate cannot be presented as an independent validation result on those same test folds. Known-family improvements do not establish unseen-family generalization.']
    (ROOT/'reports/phase2_targeted_development.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('SELECTED',selected,brief(candidates[selected]) if selected else '',flush=True)


def brief(r):
    return json.dumps({'recall':r['attack_recall'],'Bot':r['families']['Bot']['attack_recall'],'Hulk':r['families']['DoS Hulk']['attack_recall'],'macro':r['macro_family_recall'],'worst_fp_reference_day':r['worst_projected_false_flows_per_reference_day'],'threshold':r['threshold']})


if __name__=='__main__':main()
