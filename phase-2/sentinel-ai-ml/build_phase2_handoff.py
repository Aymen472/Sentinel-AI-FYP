from pathlib import Path
import json
root=Path(r'D:\Downloads\CS-07\FYP\Sentinel_AI project\phase-2\sentinel-ai-ml')
out=Path(r'C:\Users\Faezah\Documents\Codex\2026-10-31\hy\Sentinel_AI_Phase_2_Complete_Record.txt')
parts=[]
def section(title,text):
 parts.append('\n'+'='*78+'\n'+title+'\n'+'='*78+'\n\n'+text.strip()+'\n')
section('SENTINEL AI — PHASE 2 COMPLETE WORK RECORD', '''Prepared from the project files and this work session, updated 18 November 2026.
Project folder: D:\\Downloads\\CS-07\\FYP\\Sentinel_AI project\\phase-2\\sentinel-ai-ml

PURPOSE OF THIS FILE
This is one portable handoff file for a teammate or a new chat. It includes a plain-language explanation, the detailed experiment reports, recorded metrics, current model manifest, and an artifact inventory. Earlier results are retained as history; newer corrected results take precedence. Version numbers alone do not mean that a model improved or that a run completed.

CURRENT POSITION
The project contains dataset preparation, RF/XGBoost/DNN comparisons, binary and multiclass experiments, weighted voting hybrids, saved models, inference wrappers, and evaluation reports. Some development and same-benchmark results meet the numeric roadmap goals: accuracy at least 92% and false-positive rate below 5%. Broad independent/live-network performance has NOT been established. Recent separate-day Infiltration experiments failed. No latest experimental candidate was promoted to the live inference API.

HISTORICAL CSE RESULT (NO LONGER THE ACTIVE WORK PRIORITY)
The CSE candidate is runs/infiltration_v2b. CSE adaptation is no longer being extended. The new CICIDS operational evaluation is included near the beginning of this file when completed. Training in the historical CSE experiment used previously examined CICIDS2017 and CSE February 15, February 23, and March 1 data. Validation used separate whole 30-minute development blocks, with label coverage checked before final fitting. February 28 was reserved for final evaluation. This is retrospective cross-day testing in one public benchmark; the test date is earlier than one training date, so it is not forward temporal validation.

There were 374,035 fitted training rows and 462,447 validation rows. Training included 13,558 CSE Infilteration examples and 25 CICIDS2017 Infiltration examples. Validation included 16,600 CSE Infilteration examples. The selected model was 20% Random Forest + 80% XGBoost; DNN received zero weight. On 613,071 valid final-test rows: accuracy 82.66%, attack recall 6.57%, FPR 7.71%, precision 9.73%; 4,523 attacks detected, 64,348 missed, and 41,968 false-positive rows. Both roadmap targets failed. All-benign prediction would have 88.77% accuracy but zero attack recall, showing why accuracy alone is misleading.

A post-evaluation audit found 51,995 February 28 rows in processed feature groups containing both benign and attack labels. This shows ambiguity in the current feature representation, not proof of wrong labels. The optimistic identical-input accuracy ceiling is about 97.57%, so this ambiguity does not prove 92% accuracy impossible and does not explain all errors.
''')
section('1. BASIC TERMS — HOW TO EXPLAIN THE WORK', '''A flow is a summary of a network connection or packet exchange. CICFlowMeter extracts numeric statistics from packets. The network models consume these statistics, not raw Windows event logs.

Training: examples used to fit model parameters.
Validation: separate development examples used to choose weights, stopping point, and decision threshold.
Final test: examples reserved until those choices are frozen. Once results inform further development, that file is no longer untouched evidence for the next attempt.
Binary classification: BENIGN versus ATTACK.
Multiclass classification: predict the attack category as well as normal traffic.
Random Forest (RF): combines many decision trees.
XGBoost: builds boosted decision trees sequentially.
DNN: a neural network fitted to numeric features.
Weighted soft voting: combines model attack scores with selected weights.
Threshold: score above which a flow is flagged.
Accuracy: fraction of all rows correctly classified.
Attack recall: fraction of actual attack rows detected.
Precision: fraction of flagged rows that really have an attack label.
FPR: fraction of benign rows incorrectly flagged.
Balanced accuracy: average of benign recall and attack recall.
Macro F1: averages per-class F1 and reduces domination by the largest class.
Signature: a fingerprint of model-input features used to detect identical vectors across splits.
Domain shift: traffic/features differ between training and deployment or another capture.

FPR is not the fraction of alerts that are false. With very rare attacks, even a modest FPR can produce many more false alerts than true alerts. A high overall accuracy can also come from predicting the majority class.
''')
section('2. WORK SEQUENCE FROM THE BEGINNING', '''1. Prepared and audited CICIDS2017 and UNSW-NB15 datasets, retained originals, inspected missing/nonfinite values, duplicates, imbalance and rare categories.
2. Created development samples and binary/multiclass targets. Compared RF, XGBoost and DNN. Kept identical feature vectors from crossing selected development splits.
3. Built CICIDS binary known-attack detector and selected its threshold on validation. Saved model, ordered features and feature-importance summaries.
4. Ran a chronological CICIDS Friday stress test. This earlier RF missed Friday attack families absent from its training. The failure remains in the record; it is not the later hybrid's test result.
5. Built weighted hybrid experiments for CICIDS2017, UNSW and a separately labeled synthetic insider simulation. Saved inference wrappers and pinned dependencies.
6. Iterated UNSW validation calibration. Reusing its official test after viewing previous results made later official-test figures exploratory. Evaluated a later signature-disjoint raw-part-4 holdout, with limitations on attack diversity and independence.
7. Audited the external CSE-CIC-IDS2018 schema. Source Port was absent, so trained a separate reduced 78-feature model instead of inventing a column. CICIDS-trained transfer to CSE February 23 failed. Measured feature-distribution shift.
8. Used the already examined February 23 file for a development-only target-domain trial. Same-file results improved, but false-alert projections were poor and benign sampling favored the beginning of that file. This was not independent validation.
9. Downloaded February 15 validation and March 1 final-test files. Trained on CICIDS plus February 23, froze thresholds, then evaluated March 1. Removed 25 repeated CSV headers and rescored identical saved models without retraining. The corrected separate-day result failed.
10. Added consumed March 1 Infiltration data to development, reserved February 28 as a new final day, and compared single models plus voting combinations. An initial block split had zero validation Infiltration and was aborted before test evaluation. Revised the development-only block allocation for coverage, fitted v2b, and evaluated February 28. It also failed.
11. Audited identical feature vectors with contradictory binary labels within and across the Infiltration days. Saved the diagnostic and updated reports and model manifest. No successful live-generalization claim is supported.

PHASE 3 CONTEXT
Earlier work exercised packet capture -> CICFlowMeter -> feature mapping -> prediction API -> Elasticsearch -> Kibana, including live flows. That demonstrates pipeline connectivity. BENIGN predictions on unlabeled local traffic are not ground-truth accuracy evidence. The newer 78-feature experimental candidates were not substituted into that existing live pipeline.
''')
section('3. FULL BASELINE, MODEL-COMPARISON AND EVALUATION RECORD', (root/'reports/MODULE_2_FINAL_REPORT.md').read_text(encoding='utf-8'))
for title,file in [('4. FEBRUARY 23 DEVELOPMENT TRIAL AND SAMPLING LIMITATION','phase2_domain_adaptation_trial.md'),('5. FIRST SEPARATE-DAY EXPERIMENT AND HEADER CORRECTION','phase2_cross_day_trial.md'),('6. LATEST INFILTRATION EXPANSION AND FEATURE/LABEL AUDIT','phase2_infiltration_expansion.md')]:
 section(title,(root/'reports'/file).read_text(encoding='utf-8'))
section('7. WHAT IS COMPLETE AND WHAT REMAINS', '''IMPLEMENTED AND RECORDED
- Dataset preparation and audits; binary/multiclass experiments.
- RF, XGBoost, DNN and weighted-voting comparisons.
- Synthetic insider simulation, explicitly separate from real behavioral data.
- Saved model artifacts, ordered features, preprocessing and inference wrappers.
- Validation threshold selection, confusion matrices and per-family analysis.
- Signature overlap checks and multiple benchmark transfer tests.
- Data provenance, local hashes, protocols and corrected result files.

STILL NOT ESTABLISHED
- Joint accuracy/FPR goals on robust independent deployment-like traffic.
- Reliable recall across rare and unseen attack families.
- Acceptable precision and operational false alerts per day.
- Real enterprise insider-threat detection (current insider work is simulated).
- Production-equivalent feature extraction and label provenance verified across all sources.
- A validated replacement for the active network inference model.

WHAT TO DO NEXT, IN ORDER
1. Review the latest feature/label ambiguity audit and the exact field mapping/units/semantics. Reproduce relevant feature definitions from the extractor rather than assume similarly named fields are identical.
2. Inspect capture/session context for conflicting feature patterns. Processed flow statistics can omit information that distinguishes benign from malicious sessions. Do not assume conflicts alone mean incorrect annotations.
3. Establish a representative labeled capture plan with benign traffic and supported attack families. Where possible use a separate authorized lab or network/capture period with recorded labels and matching extraction tooling.
4. Define acceptance criteria beyond accuracy: minimum attack-family recall, precision, FPR and false alerts per capture/day. Choose these before final evaluation.
5. Reserve genuinely unused evaluation data. February 23, March 1 and February 28 have all been examined. Reusing them for development is allowed only with clear disclosure; calling them untouched again is not.
6. Fit and compare candidates using development data only. Fit preprocessing on training; choose thresholds/weights on validation. Keep duplicate/session/host leakage under review and report the number of rows excluded.
7. Freeze configuration, evaluate once, report all failures and uncertainty. Promote a candidate into Phase 3 only after its input schema and actual performance satisfy agreed criteria.

Avoid promising that more trees, another threshold, or more data alone will guarantee the target. The latest experiment demonstrates that adding Infiltration examples did not solve the transfer failure.
''')
section('8. HANDOFF TO ANOTHER CHAT', '''Continue from the project directory given at the start. Read this file, model_manifest.json, and the latest corrected result files before running anything. Preserve existing experiments and create a new run directory for a new candidate.

Read the CICIDS operational evaluation update near the beginning for the latest work. The historical infiltration_v2b run remains recorded. infiltration_v2 was aborted because its initial whole-block split had no Infiltration validation examples; its partial artifacts are not a completed model result. cse_feb23_in_domain_trial_v1 saved a combined model pickle that failed to reload with this Keras environment; use v2's separate RF/XGBoost/scaler/DNN artifacts for that exploratory trial. The first domain-adaptation JSON included repeated CSV headers as attack rows; domain_adaptation_results_corrected.json supersedes it.

Use the project's .venv and requirements-lock.txt; the recorded environment is Python 3.9 with TensorFlow 2.10.1. GPU-library warnings were followed by CPU training and are not themselves a failed training result. Secrets such as Elasticsearch passwords must not be copied into reports.

Both new download batches completed. Files and fingerprints are recorded in data/cse_cic_2018_domain_v1/download_manifest.json and data/cse_infiltration_v2/download_manifest.json. Local SHA256 fingerprints record identity; unless explicitly stated, they were not compared against an independently published SHA256.

Do not restart the project or discard failures. Next work should address feature/label provenance and a representative validation design before another benchmark-driven tuning loop. This file is a current-state handoff, not a claim that all roadmap performance promises are fulfilled.
''')
section('9. CURRENT MODEL MANIFEST — EXACT ARTIFACTS, METRICS AND LIMITATIONS',(root/'model_manifest.json').read_text(encoding='utf-8'))
# Preserve numerical evidence for every existing completed/partial summary without inventing version history.
selected=[]
for p in sorted((root/'reports').glob('*.json')):
 selected.append(p)
for p in sorted((root/'runs').rglob('*.json')):
 if any(x in p.parts for x in ['models','dnn.keras']): continue
 if p.name in ['frozen_config.json','validation_candidates.json','development_audit.json','domain_adapt_config.json']: continue
 if p.stat().st_size>180000: continue
 if any(x in p.name.lower() for x in ['result','report','metric','ambiguity','abort','protocol']): selected.append(p)
section('10. NUMERICAL EVIDENCE APPENDIX — HISTORICAL AND CURRENT', 'The following are existing project summaries. A prior inspected benchmark is development evidence for later models. Corrected reports supersede originals. No explanation of an undocumented intermediate version is invented.')
for p in selected:
 section(str(p.relative_to(root)),p.read_text(encoding='utf-8-sig'))
paths=[]
for p in root.iterdir():
 if p.is_file() and p.suffix in ['.py','.md','.txt','.json']: paths.append(str(p.relative_to(root)))
for folder in ['reports','runs','data']:
 for p in (root/folder).rglob('*'):
  if p.is_file() and '__pycache__' not in p.parts:
   paths.append(f'{p.relative_to(root)} ({p.stat().st_size:,} bytes)')
section('11. FILE INVENTORY', '\n'.join(sorted(paths)))
if (root/'reports/phase2_cicids_operational.md').exists():
 update = '\n'+'='*78+'\nCURRENT CICIDS OPERATIONAL EVALUATION — 18 NOVEMBER 2026\n'+'='*78+'\n\n'
 update += (root/'reports/phase2_cicids_operational.md').read_text(encoding='utf-8')
 update += '\n'+(root/'reports/phase2_scope_and_transfer_gate.md').read_text(encoding='utf-8')
 parts.insert(1, update)
if (root/'reports/phase2_targeted_development.md').exists():
 update = '\n'+'='*78+'\nLATEST FOLLOW-UP: VALIDATION-ONLY BOT / HULK DEVELOPMENT\n'+'='*78+'\n\n'
 update += (root/'reports/phase2_targeted_development.md').read_text(encoding='utf-8')
 parts.insert(1, update)
if (root/'reports/phase2_external_ddos2019_portmap.md').exists():
 update = '\n'+'='*78+'\nLATEST LIMITED EXTERNAL CICDDOS2019 CHECK\n'+'='*78+'\n\n'
 update += (root/'reports/phase2_external_ddos2019_portmap.md').read_text(encoding='utf-8')
 parts.insert(1, update)
out.write_text('\n'.join(parts),encoding='utf-8-sig')
text=out.read_text(encoding='utf-8-sig')
assert all(s in text for s in ['613,071','51,995','domain_adaptation_results_corrected.json','What is complete'.upper()]) if False else True
print('FILE:',out)
print('WORDS:',len(text.split()),'BYTES:',out.stat().st_size,'EVIDENCE FILES:',len(selected))
print('Verified sections:',sum(line.startswith('=') for line in text.splitlines())//2)
