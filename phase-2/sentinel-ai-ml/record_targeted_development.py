"""Verify and record a validation-only candidate; never promote or test it."""
import json
from pathlib import Path
import numpy as np
import improve_cicids_development as dev

ROOT=dev.ROOT;OUT=dev.OUT
results=json.loads((OUT/'results.json').read_text())
protocol=json.loads((OUT/'protocol.json').read_text())
assert dev.base.sha256(ROOT/'improve_cicids_development.py')==protocol['script_sha256']
assert dev.base.sha256(OUT/'training_indices.npy')==protocol['training_indices_sha256']
assert dev.base.sha256(OUT/'validation_indices.npy')==protocol['validation_indices_sha256']
meta,y,groups,data=dev.base.load();names=meta['classes']
tr=np.load(OUT/'training_indices.npy');va=np.load(OUT/'validation_indices.npy')
assert not np.intersect1d(groups[tr],groups[va]).size
days=np.load(dev.PREVIOUS/'day_multiplicities.npy',mmap_mode='r')[va]
chosen=results['selected_candidate']
config=None
if chosen:
    selected=results['selected_validation']
    if chosen.startswith('old_'):
        name='rf_binary_weight' if chosen=='old_rf_exact_cutoff' else 'xgb_family_weight'
        path=dev.PREVIOUS/'known_all_days'/(name+'.pkl')
        scores=np.load(dev.PREVIOUS/'known_all_days'/(name+'_validation_scores.npy'))
        recipe=[{'path':str(path.relative_to(ROOT)),'weight':1.,'sha256':dev.base.sha256(path)}]
    else:
        blend=selected.get('blend',{chosen:1.})
        scores=None;recipe=[]
        for name,weight in blend.items():
            path=OUT/(name+'.pkl')
            current=weight*np.load(OUT/(name+'_validation_scores.npy'))
            scores=current if scores is None else scores+current
            recipe.append({'path':str(path.relative_to(ROOT)),'weight':weight,'sha256':dev.base.sha256(path)})
    check=dev.assess(y[va],scores,days,names)
    for field in ['threshold','tp','fp','fn','tn','attack_recall','macro_family_recall','bottleneck_recall']:
        assert check[field]==selected[field],field
    config={'status':'development_only_pending_independent_test','candidate':chosen,'features':meta['features'],'models':recipe,'threshold':selected['threshold'],
            'comparison':'Cast the final score array to float64, then score >= threshold',
            'ensemble_numeric_contract':'Preserve native component probability dtype (RF float64, XGBoost float32); multiply by recipe weights and sum in recipe order with NumPy promotion. Cast final result to float64 for comparison.',
            'reference_normal_flows_per_day':500000,'calibrated_probability':False,'deployment_approved':False}
    dev.base.dump(OUT/'candidate_config.json',config)
dev.base.dump(OUT/'verification.json',{'passed':True,'train_validation_groups_disjoint':True,'indices_and_implementation_hashes_verified':True,'selected_validation_metrics_reproduced':bool(chosen),'test_rescored':False,'production_promotion':False})
report=ROOT/'reports/phase2_targeted_development.md'
text=report.read_text(encoding='utf-8')
if chosen and '## Per-family validation comparison' not in text:
    text+='\n## Per-family validation comparison\n\n| Family | Validation flow support | Original recall | Selected recall |\n|---|---:|---:|---:|\n'
    fmt=lambda value:'N/A' if value is None else f'{value:.2%}'
    for name,v in results['selected_validation']['families'].items():
        if name=='BENIGN':continue
        old=results['original_validation']['families'][name]
        text+=f"| {name} | {v['support']} | {fmt(old['attack_recall'])} | {fmt(v['attack_recall'])} |\n"
    text+='\nThe selected recipe and exact cutoff are saved in `candidate_config.json`. Group separation, frozen index hashes and the selected validation metrics were verified. No previous test predictions were recomputed.\n'
    report.write_text(text,encoding='utf-8')
manifest_path=ROOT/'model_manifest.json'
manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
manifest['manifest_version']=max(9,manifest['manifest_version'])
manifest['cicids_targeted_development_v1']={'run':str(OUT.relative_to(ROOT)),'selected_candidate':chosen,
 'scope':'Adaptive validation-only development; existing operational tests informed priorities but were not rerun',
 'validation_summary':{k:results['selected_validation'][k] for k in ['attack_recall','macro_family_recall','bottleneck_recall','worst_projected_false_flows_per_reference_day']} if chosen else None,
 'independent_test_pending':True,'deployment_approved':False,'live_api_model_changed':False,'report':'reports/phase2_targeted_development.md'}
manifest_path.write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
summary='''## Targeted development follow-up — 18 November 2026

Bot/DoS Hulk improvement was evaluated on existing training/validation only. Training expanded to 403,736 unique rows, preserving all 1,156 available Bot examples and increasing DoS Hulk to 100,000 and BENIGN to 200,000. Binary-balanced RF, equal-family XGBoost, softened-family XGBoost and a fixed blend grid were compared. Exact validation-negative cutoffs enforce the fixed-reference-load false-alarm budget, with score ties handled explicitly.

See `reports/phase2_targeted_development.md` for results. This is adaptive validation evidence: previously seen test failures motivated the work, but test scores were not recomputed or tuned. The operational v2 test report remains the latest completed held-out evaluation. A selected development candidate is not a newly test-validated or deployed model. Independent compatible labeled evaluation remains pending.
'''
for filename in ['README.md','reports/MODULE_2_FINAL_REPORT.md']:
    path=ROOT/filename;old=path.read_text(encoding='utf-8')
    if '## Targeted development follow-up — 18 November 2026' not in old:
        first,rest=old.split('\n',1);path.write_text(first+'\n\n'+summary+'\n'+rest,encoding='utf-8')
print('Verified and recorded development candidate:',chosen)
