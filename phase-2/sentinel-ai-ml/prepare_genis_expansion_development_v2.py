"""Prepare an explicit source-reviewed development split; no final test is scored."""
from collections import Counter,defaultdict
import hashlib,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;PROJECT=HERE.parents[1]
GENIS=PROJECT/'phase-2/module2_release_gate_v1/genis_assessment_v1'
EXPANSION=PROJECT/'phase-2/module2_release_gate_v1/genis_expansion_v2'
OLD=HERE/'runs/genis_candidate_prototype_v1';OUT=HERE/'runs/genis_expansion_development_v2'
HIST=Path('C:/Users/Faezah/Documents/Codex/2026-10-31/hy/work')
sys.path.insert(0,str(HIST/'labelled_contract_v1'));sys.path.insert(0,str(HIST/'extractor_candidate_v1'))
from split_gate import fingerprint

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def main():
 if OUT.exists():raise FileExistsError('Preserving existing run')
 freeze=json.loads((OLD/'partition_freeze.json').read_text());results=json.loads((OLD/'prototype_results.json').read_text())
 if results['state']!='prototype_training_and_single_heldout_scenario_evaluation_complete':raise ValueError('Expected completed v1 test')
 for split in ('train','validation','test'):
  if sha(OLD/(split+'.jsonl'))!=freeze['partitions'][split]['sha256']:raise ValueError('Prior frozen partition mismatch')
 reviews={}
 for capture in ('hulk_sorted_replay_retry_v1','user_sorted_replay'):
  folder=EXPANSION/'consumed_holdout_development_review_v2';summary=json.loads((folder/(capture+'_summary.json')).read_text());p=folder/(capture+'.jsonl')
  if sha(p)!=summary['review_sha256'] or not summary['previously_used_as_test']:raise ValueError('Review mismatch')
  with p.open(encoding='utf8') as f:
   for line in f:
    row=json.loads(line);key=capture+':'+row['flow_id']
    if key in reviews:raise ValueError('Duplicate review')
    reviews[key]=row
 OUT.mkdir(parents=True);streams={x:(OUT/(x+'.jsonl')).open('x',encoding='utf8',newline='\n') for x in ('train','validation')}
 counters={x:Counter() for x in streams};fps={x:set() for x in streams};train_labels=defaultdict(set);ids=set();reviewed=0;quarantine=Counter()
 try:
  def emit(row,split):
   ident=row['row_id']
   if ident in ids:raise ValueError('Duplicate row ID')
   ids.add(ident);fp=fingerprint(row['features']);fps[split].add(fp)
   if split=='train':train_labels[fp].add(row['label'])
   counters[split][row['source_family']]+=1;streams[split].write(json.dumps(row,allow_nan=False,separators=(',',':'))+'\n')
  for split in ('train','validation'):
   with (OLD/(split+'.jsonl')).open(encoding='utf8') as f:
    for line in f:emit(json.loads(line),split)
  with (OLD/'test.jsonl').open(encoding='utf8') as f:
   for line in f:
    row=json.loads(line);review=reviews.pop(row['row_id'],None)
    if review is None:raise ValueError('Missing packet review')
    reviewed+=1
    if review['source_family']!=row['source_family']:raise ValueError('Label review mismatch')
    if review['status']!='source_corroborated_candidate':quarantine[review['status']]+=1;continue
    emit(row,'train')
  if reviews:raise ValueError('Unused packet reviews')
  for stream in streams.values():stream.close()
  if fps['train'] & fps['validation']:raise ValueError('Exact vector overlaps train/validation')
  if any(len(v)>1 for v in train_labels.values()):raise ValueError('Conflicting binary labels in training')
  out={'state':'frozen_development_only_provisional_labels','contract':freeze['contract'],'feature_names':freeze['feature_names'],
    'partitions':{s:{'path':s+'.jsonl','sha256':sha(OUT/(s+'.jsonl')),'rows':sum(counters[s].values()),'source_families':dict(counters[s])} for s in streams},
    'reused_v1_test_rows_reviewed':reviewed,'reused_v1_test_quarantine':dict(quarantine),
    'cross_train_validation_exact_vectors':0,'train_binary_label_conflict_vectors':0,
    'heldout_test_assigned':False,'fresh_gotham_test_scored':False,
    'source_labels_independently_verified':False,'release_gate_passed':False,'production_approved':False,
    'preparation_code_sha256':sha(Path(__file__)), 'prior_partition_manifest_sha256':sha(OLD/'partition_freeze.json'),
    'limitations':['This is an interim development comparison; selected additional captures and fresh test remain incomplete.',
     'Hulk/user data were scored in v1 and are development-exposed, not a fresh test.',
     'Validation data was used in v1 and is reused for model selection; it is not independent evaluation.',
     'Source-rule labels are not independent proof of attack or benign behavior.',
     'All captures share one simulated testbed and campaign independence remains unverified.']}
  (OUT/'development_freeze.json').write_text(json.dumps(out,indent=2),encoding='utf8');print(json.dumps(out,indent=2),flush=True)
 except Exception as e:
  for s in streams.values():
   if not s.closed:s.close()
  (OUT/'FAILED_PREPARATION.json').write_text(json.dumps({'state':'failed','error':str(e)},indent=2));raise
if __name__=='__main__':main()
