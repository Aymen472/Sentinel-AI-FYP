"""Frozen retrospective known-family and leave-one-day-out CICIDS evaluation.

Not independent external evidence: these source days were previously inspected.
No production model is replaced. Test predictions happen only after every fold's
models and thresholds have been frozen using that fold's validation partition.
"""
import argparse
import hashlib
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier, DMatrix
from evaluate_known_groups import sha256

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / 'runs/cicids_known_groups_v1'
RUN = ROOT / 'runs/cicids_operational_v1'
SOURCE = ROOT.parent / 'AI Sentinal/data/cleaned_combined.csv'
DATES = ['2017-07-03', '2017-07-04', '2017-07-05', '2017-07-06', '2017-07-07']
SEED = 20261118
THRESHOLDS = np.r_[np.arange(0, 1.0001, .005), np.nextafter(1., 2.)]


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, allow_nan=False), encoding='utf-8')


def load():
    meta = json.loads((CACHE/'cache_metadata.json').read_text())
    labels = np.load(CACHE/'labels.npy')
    groups = np.load(CACHE/'groups.npy')
    data = np.memmap(CACHE/'features.float64', dtype='<f8', mode='r', shape=(len(labels), len(meta['features'])))
    return meta, labels, groups, data


def prepare():
    if RUN.exists():
        raise RuntimeError('Run already exists; do not overwrite frozen evidence.')
    RUN.mkdir(parents=True)
    meta, labels, groups, data = load()
    dump(RUN/'protocol.json', {
        'seed': SEED, 'source': str(SOURCE), 'historically_consumed_source': True,
        'scope': 'Retrospective within-release development; NOT pristine independent validation',
        'tests': ['known_all_days'] + ['leave_out_'+d for d in DATES],
        'group': 'Existing bidirectional five-tuple/day components joined by exact feature duplicates',
        'known_split': 'Existing frozen 60/20/20 components; Heartbleed training-only (one independent group)',
        'leave_day_out': 'Entire day test; purge all training/validation components touching test, deterministic 20% of remaining groups validation',
        'training_sampling': 'Fixed-seed uniform within each family: benign cap 80000, each attack family cap 20000; validation/test unsampled',
        'models': {'rf_binary_weight': '150 trees, balanced binary class weights, max_features=sqrt',
                   'xgb_family_weight': '200 trees, depth6, lr.08, hist; equal total benign/attack weight, equal weight per observed attack family'},
        'thresholds': THRESHOLDS.tolist(),
        'selection': 'Validation only: require worst-day projected false positive flows <50 AND overall attack recall >=.90; maximize macro attack-family recall, then overall recall, then fewer false positives. If infeasible report exploratory budget-constrained best recall, never approve.',
        'daily_budget': 50, 'daily_volume': 'Validation FPR for each source capture day multiplied by full benign flow count of that same day. Projection, NOT 24-hour deployment guarantee.',
        'daily_caveat': 'One false-positive flow counts as one false alarm; no notification grouping. Capture days are not necessarily 24h. Test source duplicates restored by multiplicity.',
        'rare_policy': 'No SMOTE in this baseline: use weighting; show all families and support, no fabricated recall for absent classes.',
        'test_access': 'Freeze all fold selections before any test prediction. Fold test days legitimately appear in other folds training, never used to alter that fold selection.',
        'explainability': 'Native exact XGBoost TreeSHAP on predetermined validation sample; log-odds contributions, not causal explanations',
        'production_promotion': False,
    })
    # Reconstruct day multiplicities in existing cache order; compare every new
    # numeric vector against the cached vector, not just metadata or row counts.
    counts = np.zeros((len(labels), 5), dtype=np.uint32)
    lookup = {}
    next_row = 0
    total = 0
    for chunk in pd.read_csv(SOURCE, chunksize=25000, low_memory=False):
        chunk.columns = chunk.columns.str.strip()
        values = chunk[meta['features']].apply(pd.to_numeric, errors='raise').to_numpy(dtype='<f8')
        if not np.isfinite(values).all():
            raise ValueError('Nonfinite source input')
        values[values == 0] = 0
        day = pd.to_datetime(chunk['Timestamp'].astype(str).str.split().str[0], format='%d/%m/%Y').dt.strftime('%Y-%m-%d')
        family = chunk['Label'].astype(str).str.strip().str.replace('\x96','-',regex=False)
        for v, d, name in zip(values, day, family):
            key = hashlib.sha256(v.tobytes()).digest()
            row = lookup.get(key)
            if row is None:
                row = next_row
                if not np.array_equal(v, data[row]) or meta['classes'][labels[row]] != name:
                    raise ValueError('Cache/source alignment failed')
                lookup[key] = row
                next_row += 1
            elif meta['classes'][labels[row]] != name:
                raise ValueError('Conflicting labels')
            counts[row, DATES.index(d)] += 1
        total += len(chunk)
        if total % 250000 == 0:
            print('Verified source rows', total, flush=True)
    assert next_row == len(labels)
    assert int(counts.sum()) == total
    np.save(RUN/'day_multiplicities.npy', counts)
    del lookup
    splits = {}
    with np.load(CACHE/'split_indices.npz') as old:
        splits['known_all_days'] = {k: old[k] for k in ['train','validation','test']}
    for j,d in enumerate(DATES):
        test = np.flatnonzero(counts[:,j] > 0)
        forbidden = np.unique(groups[test])
        eligible = ~np.isin(groups, forbidden)
        unique = np.unique(groups[eligible])
        rng = np.random.default_rng(SEED+j)
        rng.shuffle(unique)
        vg = unique[:int(.2*len(unique))]
        val = eligible & np.isin(groups, vg)
        splits['leave_out_'+d] = {'train': np.flatnonzero(eligible & ~val), 'validation': np.flatnonzero(val), 'test': test}
    frozen = {}
    for fold, parts in splits.items():
        folder = RUN/fold
        folder.mkdir()
        for a,b in [('train','validation'),('train','test'),('validation','test')]:
            assert not np.intersect1d(groups[parts[a]], groups[parts[b]]).size
        rng = np.random.default_rng(SEED)
        sampled = []
        for code,name in enumerate(meta['classes']):
            available = parts['train'][labels[parts['train']] == code]
            cap = 80000 if name == 'BENIGN' else 20000
            sampled.extend(rng.choice(available, min(cap,len(available)), replace=False).tolist())
        parts['sampled_train'] = np.asarray(sampled, dtype=np.int64)
        np.savez_compressed(folder/'split_indices.npz', **parts)
        coverage = {part:{name:int((labels[idx]==code).sum()) for code,name in enumerate(meta['classes'])} for part,idx in parts.items()}
        dump(folder/'coverage.json', coverage)
        frozen[fold] = {'split_sha256':sha256(folder/'split_indices.npz'), 'unique_rows':{k:len(v) for k,v in parts.items()}}
    dump(RUN/'freeze_manifest.json', {'source_sha256':sha256(SOURCE), 'script_sha256':sha256(Path(__file__)), 'protocol_sha256':sha256(RUN/'protocol.json'), 'day_counts_sha256':sha256(RUN/'day_multiplicities.npy'), 'cache_features_sha256':sha256(CACHE/'features.float64'), 'cache_groups_sha256':sha256(CACHE/'groups.npy'), 'cache_labels_sha256':sha256(CACHE/'labels.npy'), 'folds':frozen})
    print('All splits frozen before fitting.', flush=True)


def metric(labels, scores, weights, threshold, names):
    pred = scores >= threshold
    normal = labels == names.index('BENIGN')
    tn = int(weights[normal & ~pred].sum()); fp = int(weights[normal & pred].sum())
    fn = int(weights[~normal & ~pred].sum()); tp = int(weights[~normal & pred].sum())
    div = lambda a,b: float(a/b) if b else None
    family = {}
    for c,n in enumerate(names):
        m = labels == c; support = int(weights[m].sum()); detected = int(weights[m & pred].sum())
        family[n] = {'support':support, 'predicted_attack':detected, 'attack_recall':div(detected,support) if n!='BENIGN' else None}
    return {'accuracy':div(tn+tp,tn+fp+fn+tp), 'attack_recall':div(tp,tp+fn), 'attack_precision':div(tp,tp+fp), 'fpr':div(fp,fp+tn), 'tn':tn,'fp':fp,'fn':fn,'tp':tp,'families':family}


def threshold_table(labels, scores, day_counts, full_benign, names):
    # Efficient weighted tail counts for a fixed threshold grid.
    order = np.argsort(scores); sorted_scores = scores[order]
    positions = np.searchsorted(sorted_scores, THRESHOLDS, side='left')
    def tails(w):
        cumulative = np.r_[0.,np.cumsum(w[order],dtype=float)]
        return cumulative[-1] - cumulative[positions]
    normal = labels == names.index('BENIGN'); w = day_counts.sum(axis=1)
    tp = tails(w * ~normal); attack_total = float(w[~normal].sum())
    recalls = []; day_fps = []
    for c,n in enumerate(names):
        support = float(w[labels==c].sum())
        if n!='BENIGN' and support:
            recalls.append(tails(w*(labels==c))/support)
    for j in range(5):
        benign = float(day_counts[normal,j].sum())
        if benign:
            day_fps.append(tails(day_counts[:,j]*normal)/benign*full_benign[j])
    if not recalls or not day_fps:
        raise ValueError('Validation requires attack and normal observations')
    worst = np.max(day_fps,axis=0); macro = np.mean(recalls,axis=0)
    return [{'threshold':float(t),'attack_recall':float(tp[i]/attack_total), 'macro_family_recall':float(macro[i]), 'worst_projected_false_flows_per_capture_day':float(worst[i]), 'feasible':bool(worst[i]<50 and tp[i]/attack_total>=.90)} for i,t in enumerate(THRESHOLDS)]


def choose(rows):
    eligible = [r for r in rows if r['feasible']]
    if not eligible:
        eligible = [r for r in rows if r['worst_projected_false_flows_per_capture_day']<50]
    return max(eligible, key=lambda r:(r['macro_family_recall'],r['attack_recall'],-r['worst_projected_false_flows_per_capture_day']))


def predict(model, data, idx):
    return np.concatenate([model.predict_proba(np.asarray(data[idx[start:start+20000]],dtype=np.float32))[:,1] for start in range(0,len(idx),20000)])


def train():
    manifest = json.loads((RUN/'freeze_manifest.json').read_text())
    assert sha256(RUN/'protocol.json') == manifest['protocol_sha256']
    assert sha256(Path(__file__)) == manifest['script_sha256']
    meta,y,g,data = load(); names = meta['classes']
    counts = np.load(RUN/'day_multiplicities.npy',mmap_mode='r')
    normal = y==names.index('BENIGN'); full_benign = counts[normal].sum(axis=0)
    for fold in manifest['folds']:
        folder = RUN/fold
        if (folder/'selection.json').exists():
            continue
        assert sha256(folder/'split_indices.npz') == manifest['folds'][fold]['split_sha256']
        with np.load(folder/'split_indices.npz') as parts:
            tr = parts['sampled_train']; va = parts['validation']
        X = np.asarray(data[tr],dtype=np.float32); target = (~normal[tr]).astype(int)
        models = {'rf_binary_weight':RandomForestClassifier(n_estimators=150,class_weight='balanced',max_features='sqrt',random_state=SEED,n_jobs=4),
                  'xgb_family_weight':XGBClassifier(n_estimators=200,max_depth=6,learning_rate=.08,subsample=.9,colsample_bytree=.9,tree_method='hist',objective='binary:logistic',eval_metric='logloss',random_state=SEED,n_jobs=4)}
        choices = []
        for name,model in models.items():
            start = time.time(); print(f'{fold}: fitting {name}, {len(tr):,} rows',flush=True)
            if name.startswith('xgb'):
                weights = np.ones(len(tr)); attack_classes = np.unique(y[tr][target==1])
                for code in np.unique(y[tr]):
                    mask = y[tr]==code
                    share = .5 if names[code]=='BENIGN' else .5/len(attack_classes)
                    weights[mask] = len(tr)*share/mask.sum()
                model.fit(X,target,sample_weight=weights)
            else:
                model.fit(X,target)
            joblib.dump(model,folder/(name+'.pkl'),compress=3)
            scores = predict(model,data,va)
            np.save(folder/(name+'_validation_scores.npy'),scores)
            table = threshold_table(y[va],scores,counts[va],full_benign,names)
            dump(folder/(name+'_validation_thresholds.json'),table)
            best = dict(choose(table),model=name,training_seconds=time.time()-start)
            choices.append(best)
            print('Validation choice',json.dumps(best),flush=True)
            if name.startswith('xgb') and fold=='known_all_days':
                # Prespecified random validation sample, never chosen on test errors.
                sample = np.random.default_rng(SEED).choice(va,min(256,len(va)),replace=False)
                dm = DMatrix(np.asarray(data[sample],dtype=np.float32))
                booster = model.get_booster()
                shap = booster.predict(dm,pred_contribs=True,approx_contribs=False)
                margin = booster.predict(dm,output_margin=True)
                assert np.allclose(shap.sum(axis=1),margin,atol=1e-4)
                np.savez_compressed(folder/'xgb_validation_treeshap.npz',indices=sample,contributions=shap,raw_margin=margin)
                ranking = sorted(zip(meta['features'],np.abs(shap[:,:-1]).mean(axis=0)),key=lambda x:-x[1])
                dump(folder/'xgb_shap_summary.json',{'model':name,'scope':'256 random validation rows; raw-margin/log-odds TreeSHAP, not causal and not RF explanation','additivity_verified':True,'ranking':[{'feature':n,'mean_absolute_shap':float(v)} for n,v in ranking]})
        approved = [r for r in choices if r['feasible']]
        best = max(approved or choices,key=lambda r:(r['macro_family_recall'],r['attack_recall'],-r['worst_projected_false_flows_per_capture_day']))
        dump(folder/'selection.json',{'selected':best,'candidates':choices,'validation_gate_passed':best['feasible'],'model_sha256':sha256(folder/(best['model']+'.pkl')),'test_evaluated':False})
    dump(RUN/'all_selections_frozen.json',{fold:sha256(RUN/fold/'selection.json') for fold in manifest['folds']})


def evaluate():
    frozen = json.loads((RUN/'all_selections_frozen.json').read_text())
    meta,y,g,data = load(); names = meta['classes']; counts = np.load(RUN/'day_multiplicities.npy',mmap_mode='r')
    full_benign = counts[y==names.index('BENIGN')].sum(axis=0)
    results = {}
    for fold,checksum in frozen.items():
        folder = RUN/fold
        assert sha256(folder/'selection.json') == checksum
        if (folder/'test_results.json').exists():
            results[fold] = json.loads((folder/'test_results.json').read_text()); continue
        selection = json.loads((folder/'selection.json').read_text()); selected = selection['selected']
        assert sha256(folder/(selected['model']+'.pkl')) == selection['model_sha256']
        with np.load(folder/'split_indices.npz') as parts:
            te=parts['test']; tr=parts['sampled_train']
        model = joblib.load(folder/(selected['model']+'.pkl'))
        scores = predict(model,data,te); np.save(folder/'test_scores.npy',scores)
        days = counts[te].copy()
        if fold!='known_all_days':
            j = DATES.index(fold.replace('leave_out_',''))
            days[:,[k for k in range(5) if k!=j]]=0
        threshold = selected['threshold']
        report = metric(y[te],scores,days.sum(axis=1),threshold,names)
        for code,name in enumerate(names):
            report['families'][name]['training_unique_support']=int((y[tr]==code).sum())
            report['families'][name]['seen_in_training']=bool((y[tr]==code).any())
        daily = {}
        for j,d in enumerate(DATES):
            if not days[:,j].sum(): continue
            m = metric(y[te],scores,days[:,j],threshold,names)
            daily[d] = {'test_flow_support':int(days[:,j].sum()), 'false_positive_flows':m['fp'],'normal_support':m['tn']+m['fp'],
                        'projected_false_flows_at_full_day_normal_volume':float(m['fpr']*full_benign[j]) if m['fpr'] is not None else None,
                        'count_type':'full held-out capture day' if fold!='known_all_days' else 'held-out group subset; full-day number is a projection'}
        report.update({'model':selected['model'],'threshold':threshold,'validation_gate_passed':selection['validation_gate_passed'],'daily':daily,'test_consumed':True,'deployment_approved':False})
        dump(folder/'test_results.json',report); results[fold]=report
        print(fold,'TEST',json.dumps({k:report[k] for k in ['accuracy','attack_recall','fpr','fp','fn']}),flush=True)
    dump(RUN/'results.json',results)
    lines=['# CICIDS2017 operational evaluation','', 'Retrospective development evidence, not an independent new dataset. All fold selections were frozen before test scoring. CSE adaptation was not extended.','', '| Evaluation | Model | Accuracy | Attack recall | FPR | FP flows | Validation gate |','|---|---|---:|---:|---:|---:|---|']
    pct=lambda v: 'N/A' if v is None else f'{100*v:.3f}%'
    for fold,r in results.items():
        lines.append(f"| {fold} | {r['model']} | {pct(r['accuracy'])} | {pct(r['attack_recall'])} | {pct(r['fpr'])} | {r['fp']} | {r['validation_gate_passed']} |")
    lines += ['', '## Per-family detection recall','', 'These are binary attack-detection recalls, not multiclass attribution accuracy. Zero support is N/A. Seen refers to this fold training sample.','']
    for fold,r in results.items():
        lines += ['### '+fold,'','| Family | Test support | Seen in training | Recall |','|---|---:|---|---:|']
        for n,v in r['families'].items():
            if n!='BENIGN':lines.append(f"| {n} | {v['support']} | {v['seen_in_training']} | {pct(v['attack_recall'])} |")
        lines += ['', 'Daily false-positive accounting:','']
        for d,v in r['daily'].items():
            lines.append(f"- {d}: {v['false_positive_flows']} observed FP / {v['normal_support']} normal test flows; full-day normal-volume projection {v['projected_false_flows_at_full_day_normal_volume']}; {v['count_type']}.")
        lines.append('')
    lines += ['## Limits and next gate','', 'An infeasible validation gate produces a clearly marked exploratory budget-constrained candidate, not deployment approval. The 50/day budget is a point estimate for recorded capture volume, not a 24-hour guarantee or upper confidence bound. Monday has no attack labels, so attack recall is N/A. Heartbleed has one independent group; no reliable known-family holdout estimate is possible. Rare-family support remains too small for strong claims. Prior source exposure remains disclosed even with fresh frozen folds.', '', 'All original duplicate flow multiplicities are restored for evaluation counts. Training uses capped unique vectors and class/family weights. No SMOTE was applied; no synthetic test observations were created. No cross-dataset transfer claim is made: CICIDS/UNSW require an independently verified feature/label contract first.', '', 'XGBoost TreeSHAP explains that candidate on a predetermined validation sample; it does not explain a selected Random Forest. Contributions sum to raw log-odds, not probabilities. Do not select features or tune thresholds on these test results. Production artifacts remain unchanged.']
    (ROOT/'reports/phase2_cicids_operational.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('stage',choices=['prepare','train','evaluate']);args=parser.parse_args()
    {'prepare':prepare,'train':train,'evaluate':evaluate}[args.stage]()
