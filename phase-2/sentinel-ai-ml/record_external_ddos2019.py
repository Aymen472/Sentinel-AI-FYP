"""Verify evidence consistency and record the external result without tuning."""
import json
from pathlib import Path
from evaluate_known_groups import sha256
ROOT=Path(__file__).resolve().parent
RUN=ROOT/'runs/external_ddos2019_portmap_v1'
result=json.loads((RUN/'results.json').read_text())
protocol=json.loads((RUN/'protocol.json').read_text())
started=json.loads((RUN/'TEST_STARTED.json').read_text())
assert started['protocol_sha256']==sha256(RUN/'protocol.json')
assert started['script_sha256']==sha256(ROOT/'evaluate_ddos2019_external.py')
assert result['threshold']==protocol['frozen_config']['threshold']
for model in protocol['frozen_config']['models']:assert sha256(ROOT/model['path'])==model['sha256']
assert sha256(ROOT/'runs/cicids_targeted_development_v1/candidate_config.json')==protocol['config_sha256']
m=result['valid_rows']
assert result['counts']['raw_rows']==m['rows']+result['counts']['rejected_rows']
assert sum(v['rows'] for v in result['source_family_results'].values())==m['rows']
assert result['excluding_prior_cicids_overlap']['rows']==m['rows']-result['counts']['prior_cicids_feature_overlap']
for metrics in [m,result['excluding_prior_cicids_overlap'],result['excluding_prior_overlap_and_internal_duplicates']]:
    assert metrics['rows']==sum(metrics[k] for k in ['tp','tn','fp','fn'])
    assert abs(metrics['accuracy']-(metrics['tp']+metrics['tn'])/metrics['rows'])<1e-12
(RUN/'verification.json').write_text(json.dumps({'passed':True,'count_reconciliation':True,'frozen_model_and_config_hashes_match':True,'threshold_unchanged':True,'protocol_and_evaluator_hashes_match':True,'official_source_identity_verified':False,'independent_all_family_validation':False},indent=2),encoding='utf-8')
p=ROOT/'model_manifest.json';manifest=json.loads(p.read_text(encoding='utf-8'))
manifest['manifest_version']=max(10,manifest['manifest_version'])
manifest['external_ddos2019_portmap_v1']={'run':str(RUN.relative_to(ROOT)),'scope':result['scope'],'metrics_valid_rows':m,'test_consumed':True,'threshold_unchanged':True,'model_unchanged':True,'mirror_checksum_verified':True,'official_source_checksum_verified':False,'deployment_approved':False,'report':'reports/phase2_external_ddos2019_portmap.md'}
p.write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
fmt=lambda v:'N/A' if v is None else f'{100*v:.4f}%'
report_path=ROOT/'reports/phase2_external_ddos2019_portmap.md'
report=report_path.read_text(encoding='utf-8')
if '## Overlap sensitivity' not in report:
    report+='\n## Overlap sensitivity\n\n| Population | Rows | Attack recall | FPR | FP | FN |\n|---|---:|---:|---:|---:|---:|\n'
    for label,key in [('All valid rows','valid_rows'),('Exclude prior CICIDS feature matches','excluding_prior_cicids_overlap'),('Also deduplicate external feature vectors','excluding_prior_overlap_and_internal_duplicates')]:
        row=result[key]
        report+=f"| {label} | {row['rows']} | {fmt(row['attack_recall'])} | {fmt(row['false_positive_rate'])} | {row['fp']} | {row['fn']} |\n"
    report+='\nCount reconciliation and unchanged model/config/threshold hashes passed verification. Exact feature matching is a conservative overlap check, not proof of collection independence.\n'
    report_path.write_text(report,encoding='utf-8')
summary=f'''## Limited external DDoS check — 18 November 2026

The frozen targeted-development candidate was evaluated on the complete CICDDoS2019 `03-11/Portmap.csv` from a revision-pinned public mirror. The file was selected by size before predictions; the download matched mirror SHA256 metadata. Official-source byte identity and exact extractor build equivalence remain unverified. All 79 required features were present and a duration/rate consistency check passed. Model and threshold were unchanged.

On {m['rows']:,} valid rows: accuracy {fmt(m['accuracy'])}, attack recall {fmt(m['attack_recall'])}, precision {fmt(m['attack_precision'])}, FPR {fmt(m['false_positive_rate'])}; {m['fp']:,} false-positive flows and {m['fn']:,} missed attacks. {result['counts']['rejected_rows']:,} invalid rows were rejected and counted. Overlap/duplicate sensitivity results are saved. This file is now consumed evaluation evidence. No 24-hour false-alert-budget claim, Bot/DoS Hulk certification, production promotion or CSE adaptation follows from this limited result.

See `reports/phase2_external_ddos2019_portmap.md` and `runs/external_ddos2019_portmap_v1/results.json`.
'''
for filename in ['README.md','reports/MODULE_2_FINAL_REPORT.md']:
    p=ROOT/filename;old=p.read_text(encoding='utf-8')
    if '## Limited external DDoS check — 18 November 2026' not in old:
        first,rest=old.split('\n',1);p.write_text(first+'\n\n'+summary+'\n'+rest,encoding='utf-8')
print('External evaluation evidence verified and recorded.')
