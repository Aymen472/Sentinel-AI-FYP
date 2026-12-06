"""Record completed operational evaluation without promoting a model."""
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent
RUN=ROOT/'runs/cicids_operational_v2'
results=json.loads((RUN/'results.json').read_text())
assert json.loads((RUN/'verification.json').read_text())['passed']
known=results['known_all_days']
manifest_path=ROOT/'model_manifest.json'
manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
manifest['manifest_version']=max(8,manifest['manifest_version'])
manifest['last_updated']='2026-11-18'
manifest['cicids_operational_v2']={
    'purpose':'Retrospective all-days known-family and five leave-one-day-out evaluations',
    'run':'runs/cicids_operational_v2',
    'report':'reports/phase2_cicids_operational.md',
    'source_rows_verified':2827876,
    'known_family_selected_model':known['model'],
    'known_family_threshold':known['threshold'],
    'known_family_accuracy':known['accuracy'],
    'known_family_attack_recall':known['attack_recall'],
    'known_family_fpr':known['fpr'],
    'known_family_test_fp_flows':known['fp'],
    'friday_unseen_recall':results['leave_out_2017-07-07']['attack_recall'],
    'thursday_unseen_fp_flows':results['leave_out_2017-07-06']['fp'],
    'threshold_source':'validation only; fixed 500000 benign flows/day reference load; <50 projected FP and >=90% overall attack recall',
    'split_disjointness':'bidirectional five-tuple/day components linked by exact duplicate features',
    'pristine_external_test':False,
    'cse_adaptation_extended':False,
    'deployment_approved':False,
    'live_api_model_changed':False,
    'remaining':['Weak unseen-family recall','Bot/DoS Hulk known-family misses','Very small rare-family support','Independent labeled validation','CICIDS/UNSW common feature contract','Live extractor semantic repair/parity'],
}
manifest_path.write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
update='''## Current evaluation — 18 November 2026

The CICIDS operational evaluation is complete: all-days known-family holdout plus five leave-one-day-out folds, frozen group-separated splits, validation-only thresholds, rare-family weighting, day-level false-positive counts, and validation TreeSHAP. Source verification covered all 2,827,876 rows. The final run is `runs/cicids_operational_v2`; v1 training/splits were reused, and its source-volume calibration was replaced before any test prediction with a fixed 500,000 benign flows/day reference load.

The known-family candidate achieved 98.32% accuracy, 91.39% overall attack recall and 0.00305% FPR (14 false-positive held-out flows). DDoS/PortScan/Bot recall was 98.61%/94.74%/76.35%. Full-day false-positive projections from the group holdout range from about 4.93 to 29.54, but are estimates, not 24-hour guarantees.

Unseen-family detection remains weak: held-out Friday recall was 2.14%; held-out Thursday had zero attack recall and 981 false-positive flows. Passing validation did not ensure held-out-day success. The known-family score is not independent external evidence and does not replace the historical Friday failure with a success claim. Heartbleed has no independent known-family test group; other rare classes have tiny supports.

See `reports/phase2_cicids_operational.md`, `reports/phase2_scope_and_transfer_gate.md`, and `reports/cicids_operational_figures/`. CSE adaptation is no longer being expanded. No experimental candidate was promoted to the live API. The next phase of model improvement must use development/validation evidence; these test folds are now consumed.
'''
for filename in ['README.md','reports/MODULE_2_FINAL_REPORT.md']:
    path=ROOT/filename
    old=path.read_text(encoding='utf-8')
    if '## Current evaluation — 18 November 2026' not in old:
        first,rest=old.split('\n',1)
        path.write_text(first+'\n\n'+update+'\n'+rest,encoding='utf-8')
report=ROOT/'reports/phase2_cicids_operational.md'
text=report.read_text(encoding='utf-8')
if '## Interpretation and verification' not in text:
    text+='''
## Interpretation and verification

Including Friday families in training fixes the earlier missing-coverage condition, but does not eliminate errors: known-family DDoS recall is 98.61%, PortScan 94.74%, and Bot 76.35%. The same known-family candidate misses 15.90% of DoS Hulk test flows. Rare-family estimates with supports 7 or 8 are not reliable population guarantees.

The unseen-Friday fold yields only 2.14% overall recall: DDoS 4.79%, PortScan 0.038%, Bot 0%. Thursday yields zero attack recall and 981 false-positive flows, exceeding the operational budget. Tuesday's 96.89% accuracy coexists with just 0.007% attack recall. This is why accuracy and few false alarms cannot stand alone as success criteria.

Verification reproduced metrics from saved scores, reproduced thresholds from validation scores at the fixed reference load, checked saved model/split hashes and disjoint groups, and accounted for all 2,827,876 original source rows across the five day tests. Three focused protocol tests passed. No thresholds were changed after test scoring.

Figures: `cicids_operational_figures/known_family_recall.png`, `cicids_operational_figures/friday_unseen_family_recall.png`, `cicids_operational_figures/xgb_validation_shap.png`.

Reproduction order: `evaluate_cicids_operational.py prepare`, `evaluate_cicids_operational.py train`, `finalize_cicids_operational.py`, `verify_cicids_operational.py`, `render_cicids_operational.py`. Existing run directories are intentionally protected from overwrite. Archive a separate copy of the project or choose new run paths for a new experiment; do not delete original evidence. The original v1 `evaluate` stage is not the accepted final evaluation.
'''
    report.write_text(text,encoding='utf-8')
print('Manifest, README, final report and operational interpretation updated; active model paths unchanged.')
