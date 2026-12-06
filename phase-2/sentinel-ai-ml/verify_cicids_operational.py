"""Verify saved evidence without fitting or changing any model/threshold."""
import json
from pathlib import Path
import numpy as np
import evaluate_cicids_operational as base

ROOT=Path(__file__).resolve().parent
RUN=ROOT/'runs/cicids_operational_v2'
meta,y,g,data=base.load()
counts=np.load(RUN/'day_multiplicities.npy',mmap_mode='r')
results=json.loads((RUN/'results.json').read_text())
manifest=json.loads((RUN/'freeze_manifest.json').read_text())
selections=json.loads((RUN/'all_selections_frozen.json').read_text())
assert base.sha256(RUN/'protocol.json')==manifest['protocol_sha256']
assert base.sha256(RUN/'day_multiplicities.npy')==manifest['day_counts_sha256']
total=0
for fold,r in results.items():
    folder=RUN/fold
    assert base.sha256(folder/'split_indices.npz')==manifest['folds'][fold]['split_sha256']
    assert base.sha256(folder/'selection.json')==selections[fold]
    selection=json.loads((folder/'selection.json').read_text())
    assert base.sha256(folder/(r['model']+'.pkl'))==selection['model_sha256']
    with np.load(folder/'split_indices.npz') as p:
        for a,b in [('train','validation'),('train','test'),('validation','test')]:
            assert not np.intersect1d(g[p[a]],g[p[b]]).size
        te=p['test'];va=p['validation']
    val_scores=np.load(folder/(r['model']+'_validation_scores.npy'))
    recalculated=base.choose(base.threshold_table(y[va],val_scores,counts[va],np.full(5,500000),meta['classes']))
    assert recalculated['threshold']==r['threshold']
    if fold=='known_all_days':w=counts[te].sum(axis=1)
    else:w=counts[te,base.DATES.index(fold.replace('leave_out_',''))]
    recomputed=base.metric(y[te],np.load(folder/'test_scores.npy'),w,r['threshold'],meta['classes'])
    for field in ['tp','fp','fn','tn','attack_recall','accuracy','fpr']:
        assert recomputed[field]==r[field],(fold,field)
    if fold!='known_all_days':total+=sum(r[k] for k in ['tp','fp','fn','tn'])
assert total==2827876
assert not list((ROOT/'runs/cicids_operational_v1').glob('*/test_scores.npy'))
base.dump(RUN/'verification.json',{'passed':True,'folds_verified':6,'group_overlap':False,'thresholds_reproduced_from_validation_only':True,'saved_metrics_reproduced':True,'leave_day_out_original_rows_accounted_for':total,'model_and_split_hashes_verified':True,'production_promotion':False})
print('Verified 6 folds, frozen hashes, group separation, validation thresholds, test metrics, all 2,827,876 original rows.')
