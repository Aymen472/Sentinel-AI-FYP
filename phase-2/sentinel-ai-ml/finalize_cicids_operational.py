"""Finalize a fixed-load validation-only budget before any test scoring.

v1 training and splits are retained. Its source-volume threshold projections are
superseded before tests. No model refit, new split, or test-driven selection.
"""
import json
import shutil
from pathlib import Path
import numpy as np
import evaluate_cicids_operational as base

ROOT=Path(__file__).resolve().parent
OLD=ROOT/'runs/cicids_operational_v1'
NEW=ROOT/'runs/cicids_operational_v2'


def main():
    if NEW.exists():raise RuntimeError('Do not overwrite final evidence')
    if list(OLD.glob('*/test_results.json')) or list(OLD.glob('*/test_scores.npy')):
        raise RuntimeError('This correction must happen before any v1 test scoring')
    prior=json.loads((OLD/'all_selections_frozen.json').read_text())
    meta,y,g,data=base.load();names=meta['classes']
    NEW.mkdir()
    protocol=json.loads((OLD/'protocol.json').read_text())
    protocol['daily_volume']='Fixed 500000 benign flows per reference day; NEVER estimated from held-out test labels. Worst per-day validation FPR times this fixed load must be <50.'
    protocol['revision']='v2 before test: replace full-source benign volumes in threshold selection with fixed reference load. Reuse identical frozen splits, fitted models and validation scores.'
    protocol['reference_normal_flows_per_day']=500000
    protocol['daily_caveat']='Validation reference-load estimate, not a measured 24h forecast or confidence bound. Test full held-out capture days report actual raw FP flows; subset projections are separately labeled.'
    base.dump(NEW/'protocol.json',protocol)
    shutil.copy2(OLD/'day_multiplicities.npy',NEW/'day_multiplicities.npy')
    counts=np.load(NEW/'day_multiplicities.npy',mmap_mode='r')
    manifest=json.loads((OLD/'freeze_manifest.json').read_text())
    manifest['training_implementation_sha256']=manifest.pop('script_sha256')
    manifest['finalizer_sha256']=base.sha256(Path(__file__))
    manifest['protocol_sha256']=base.sha256(NEW/'protocol.json')
    manifest['pretest_revision']=True
    base.dump(NEW/'freeze_manifest.json',manifest)
    for fold in prior:
        old=OLD/fold;folder=NEW/fold;folder.mkdir()
        assert base.sha256(old/'selection.json')==prior[fold]
        for filename in ['split_indices.npz','coverage.json','rf_binary_weight.pkl','xgb_family_weight.pkl','rf_binary_weight_validation_scores.npy','xgb_family_weight_validation_scores.npy']:
            shutil.copy2(old/filename,folder/filename)
        for file in old.glob('*shap*'):shutil.copy2(file,folder/file.name)
        assert base.sha256(folder/'split_indices.npz')==manifest['folds'][fold]['split_sha256']
        with np.load(folder/'split_indices.npz') as p:va=p['validation']
        choices=[]
        for name in ['rf_binary_weight','xgb_family_weight']:
            scores=np.load(folder/(name+'_validation_scores.npy'))
            table=base.threshold_table(y[va],scores,counts[va],np.full(5,500000),names)
            for row in table:
                row['worst_projected_false_flows_per_reference_day']=row['worst_projected_false_flows_per_capture_day']
            base.dump(folder/(name+'_validation_thresholds.json'),table)
            best=dict(base.choose(table),model=name)
            choices.append(best)
        eligible=[r for r in choices if r['feasible']]
        selected=max(eligible or choices,key=lambda r:(r['macro_family_recall'],r['attack_recall'],-r['worst_projected_false_flows_per_capture_day']))
        base.dump(folder/'selection.json',{'selected':selected,'candidates':choices,'validation_gate_passed':selected['feasible'],'model_sha256':base.sha256(folder/(selected['model']+'.pkl')),'reference_normal_flows_per_day':500000,'test_evaluated':False,'legacy_field_note':'worst_projected_false_flows_per_capture_day in threshold files is a backward-compatible field name; v2 uses fixed reference-day load, not source day counts'})
        print(fold,'fixed-load validation selection',json.dumps(selected),flush=True)
    base.dump(NEW/'all_selections_frozen.json',{fold:base.sha256(NEW/fold/'selection.json') for fold in prior})
    base.dump(OLD/'SUPERSEDED_BEFORE_TEST.json',{'reason':'Full-source benign volumes replaced with fixed reference load for strict validation-only calibration','test_evaluated':False,'replacement':str(NEW)})
    base.RUN=NEW
    base.evaluate()
    report=ROOT/'reports/phase2_cicids_operational.md'
    text=report.read_text(encoding='utf-8')
    text=text.replace('The 50/day budget is a point estimate for recorded capture volume','The validation 50/day budget is a point estimate at a fixed 500,000 benign flows/day reference load')
    text += '\n## Pre-test protocol correction\n\nv1 fitted models and splits were reused unchanged. Before any test prediction, v2 replaced full-source benign volumes in threshold selection with a fixed 500,000 normal flows/day reference load. Only validation scores selected the final model/threshold. Actual test-day false-positive counts and explicitly marked subset projections are reported separately. v1 has no test results. Final artifacts are in `runs/cicids_operational_v2/`.\n'
    report.write_text(text,encoding='utf-8')


if __name__=='__main__':main()
