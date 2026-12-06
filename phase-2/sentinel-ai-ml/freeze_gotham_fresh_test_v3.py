"""Seal source-corresponded fresh-scenario test after model choice, without scoring."""
from collections import Counter,defaultdict
import json,hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;PROJECT=HERE.parents[1];GATE=PROJECT/'phase-2/module2_release_gate_v1'
EXTRA=GATE/'genis_expansion_v2';RUN=HERE/'runs/genis_expanded_capture_comparison_v3'
HIST=Path('C:/Users/Faezah/Documents/Codex/2026-10-31/hy/work')
sys.path.insert(0,str(HIST/'labelled_contract_v1'));sys.path.insert(0,str(HIST/'extractor_candidate_v1'))
from extractor import model_features
from split_gate import fingerprint

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def main():
 out=RUN/'fresh_test_freeze.json';testpath=RUN/'fresh_test.jsonl'
 if out.exists() or testpath.exists() or (RUN/'fresh_test_results.json').exists():raise FileExistsError('Refusing to replace or rescore fresh test')
 comp_path=RUN/'validation_comparison.json';comp=json.loads(comp_path.read_text());devpath=RUN/'development_freeze.json';dev=json.loads(devpath.read_text())
 if sha(devpath)!=comp['development_freeze_sha256'] or comp['fresh_test_scored'] is not False:raise ValueError('Development selection mismatch')
 reproducibility=json.loads((RUN/'artifact_reproduction_check.json').read_text())
 if reproducibility['comparison_sha256']!=sha(comp_path):raise ValueError('Saved-model reproduction mismatch')
 seal_path=RUN/'pretest_selection_seal.json';seal=json.loads(seal_path.read_text())
 if seal['validation_comparison_sha256']!=sha(comp_path) or seal['selected_candidate']!=comp['selected_candidate'] or seal['fresh_test_scored'] is not False:raise ValueError('Pretest model selection seal mismatch')
 if sha(EXTRA/'research_plan.json')!=seal['research_plan_sha256']:raise ValueError('Pretest policy changed')
 audit_path=EXTRA/'gotham_test_label_audit_v2.json';audit=json.loads(audit_path.read_text());decision_path=EXTRA/'gotham_test_label_decisions_v2.jsonl'
 if audit['state']!='completed_source_packet_correspondence_not_final_test_approval' or audit['test_model_scored'] is not False or sha(decision_path)!=audit['decisions_sha256']:raise ValueError('Test label audit unavailable or mismatched')
 overlap=json.loads((EXTRA/'expanded_capture_overlap_v2.json').read_text());packet=json.loads((EXTRA/'cross_dataset_packet_overlap_expanded_v2.json').read_text())
 sessions=json.loads((EXTRA/'cross_dataset_session_overlap_v2.json').read_text())
 if sessions['state']!='complete_conservative_session_overlap_preflight' or sessions['all_zero'] is not True or sessions['test_model_scored'] is not False:raise ValueError('Development/test session overlap preflight failed')
 if packet['test_labels_or_model_scores_read'] is not False:raise ValueError('Unexpected packet check')
 if any(x.get('overlap_occurrences',{}).get('exact_bytes_timestamp_wirelen_linktype',0) for x in packet['test_candidates'].values()):raise ValueError('Packet record overlap')
 for e in overlap['comparisons']:
  if e['against_split']=='test' and e['counts'].get('overlapping_tuple_time_rows',0):raise ValueError('Test session overlap')
 decisions={}
 with decision_path.open(encoding='utf8') as f:
  for line in f:
   d=json.loads(line);key=(d['capture'],d['flow_id'])
   if key in decisions:raise ValueError('Duplicate test decision')
   decisions[key]=d
 devfp=set()
 for split in ('train','validation'):
  p=RUN/(split+'.jsonl')
  if sha(p)!=dev['partitions'][split]['sha256']:raise ValueError('Frozen development changed')
  with p.open(encoding='utf8') as f:
   for line in f:devfp.add(fingerprint(json.loads(line)['features']))
 labels={'benign':0,'udp scan':1,'coap amplification':1};sources={'coap':GATE/'gotham_coap_sorted_blinded_replay_v1','benign':GATE/'gotham_benign_blinded_replay_v1'}
 rows=[];classes=Counter();families=Counter();fps=defaultdict(set);seen=set()
 for capture,folder in sources.items():
  m=json.loads((folder/'manifest.json').read_text());raw=folder/'raw.jsonl'
  if sha(raw)!=m['raw_sha256'] or m['raw_sha256']!=audit['captures'][capture]['raw_sha256']:raise ValueError('Test replay hash mismatch')
  with raw.open(encoding='utf8') as f:
   for line in f:
    r=json.loads(line);key=(capture,r['flow_id']);d=decisions.pop(key,None)
    if d is None:raise ValueError('Missing test decision')
    if d['status']!='source_packet_correspondence':continue
    family=d['source_label'];y=labels.get(family.strip().lower())
    if y is None:continue
    ident=capture+':'+r['flow_id']
    if ident in seen:raise ValueError('Duplicate test identity')
    seen.add(ident);features=model_features(r);fp=fingerprint(features)
    if fp in devfp:raise ValueError('Test feature overlaps development')
    fps[fp].add(y);classes[y]+=1;families[family]+=1
    rows.append({'row_id':ident,'source_capture':capture,'source_family':family,'label':y,'features':features})
 if decisions:raise ValueError('Unaccounted test decisions')
 if classes[0]<100 or classes[1]<100:raise ValueError('Test lacks predeclared minimum source-corresponded class support')
 with testpath.open('x',encoding='utf8',newline='\n') as f:
  for row in rows:f.write(json.dumps(row,allow_nan=False,separators=(',',':'))+'\n')
 result={'state':'frozen_source_corresponded_research_test_not_production_approved','test_sha256':sha(testpath),
  'test_rows':len(rows),'binary_class_counts':dict(classes),'source_family_counts':dict(families),
  'same_vector_conflicting_binary_labels':sum(len(x)>1 for x in fps.values()),
  'model_selection_sha256':sha(comp_path),'pretest_selection_seal_sha256':sha(seal_path),'selected_candidate':comp['selected_candidate'],
  'selected_threshold':comp['comparisons'][comp['selected_candidate']]['threshold'],
  'label_audit_sha256':sha(audit_path),'development_freeze_sha256':sha(devpath),
  'test_model_scored':False,'production_approved':False,'independent_ground_truth_verified':False,
  'limitations':['Publisher CSV correspondence and source rules do not independently authenticate attack-event logs.',
   'One IoT testbed/device with a small amount of benign traffic and narrow attack-family support is not broad deployment validation.',
   'Test packet contents, labels and features were inspected for provenance before this seal; no model scores were used.',
   'Only exact packet, tuple-time and feature overlap checks have been performed; hidden campaign/near-duplicate relationships may remain.']}
 out.write_text(json.dumps(result,indent=2),encoding='utf8');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
