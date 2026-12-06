"""Freeze source-reviewed expanded development data; never score test here."""
from collections import Counter,defaultdict
import hashlib,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;PROJECT=HERE.parents[1];GATE=PROJECT/'phase-2/module2_release_gate_v1'
EXTRA=GATE/'genis_expansion_v2';OLD=HERE/'runs/genis_expansion_development_v2';OUT=HERE/'runs/genis_expanded_capture_comparison_v3'
HIST=Path('C:/Users/Faezah/Documents/Codex/2026-10-31/hy/work')
sys.path.insert(0,str(HIST/'labelled_contract_v1'));sys.path.insert(0,str(HIST/'extractor_candidate_v1'))
from split_gate import fingerprint
from extractor import model_features

NEW={'ssh_ftp_sorted_replay':'train','slowloris_sorted_replay':'validation'}
TEST={'coap':GATE/'gotham_coap_sorted_blinded_replay_v1','benign':GATE/'gotham_benign_blinded_replay_v1'}
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def pairs(name):
 raw=EXTRA/name/'raw.jsonl';review=EXTRA/(name+'_packet_review.jsonl')
 m=json.loads((EXTRA/name/'manifest.json').read_text());s=json.loads((EXTRA/(name+'_packet_review_summary.json')).read_text())
 if sha(raw)!=m['raw_sha256'] or sha(review)!=s['flow_review_sha256'] or m['raw_sha256']!=s['raw_sha256']:raise ValueError('New capture/review checksum mismatch')
 count=0
 with raw.open(encoding='utf8') as f,review.open(encoding='utf8') as g:
  for a,b in zip(f,g,strict=True):
   r=json.loads(a);d=json.loads(b);count+=1
   if r['flow_id']!=d['flow_id']:raise ValueError('Flow/review ID mismatch')
   if d['status']=='source_corroborated_candidate':
    if not d['source_family']:raise ValueError('Missing source label')
    yield r,d
 if count!=m['flow_records'] or count!=s['flows']:raise ValueError('Flow count mismatch')
def main():
 if OUT.exists():raise FileExistsError('Refusing to overwrite')
 old=json.loads((OLD/'development_freeze.json').read_text());pre=json.loads((EXTRA/'expanded_capture_overlap_v2.json').read_text())
 if pre['state']!='completed_capture_overlap_preflight':raise ValueError('Overlap preflight unavailable')
 for entry in pre['comparisons']:
  if entry['counts'].get('overlapping_tuple_time_rows',0):raise ValueError('New capture has unresolved opposite-split session overlap')
 old_sets={};old_labels={};testset=set();source_hashes={}
 for split in ('train','validation'):
  p=OLD/(split+'.jsonl')
  if sha(p)!=old['partitions'][split]['sha256']:raise ValueError('Old development input hash mismatch')
  d=defaultdict(set)
  with p.open(encoding='utf8') as f:
   for line in f:
    row=json.loads(line);d[fingerprint(row['features'])].add(row['label'])
  if any(len(v)>1 for v in d.values()):raise ValueError('Existing binary ambiguity')
  old_labels[split]=d;old_sets[split]=set(d);source_hashes[split]=sha(p)
 if old_sets['train']&old_sets['validation']:raise ValueError('Existing split overlap')
 for name,folder in TEST.items():
  manifest=json.loads((folder/'manifest.json').read_text());p=folder/'raw.jsonl'
  if sha(p)!=manifest['raw_sha256']:raise ValueError('Test preflight source hash mismatch')
  source_hashes['test_'+name]=manifest['raw_sha256']
  with p.open(encoding='utf8') as f:
   for line in f:testset.add(fingerprint(model_features(json.loads(line))))
 if (old_sets['train']|old_sets['validation'])&testset:raise ValueError('Existing development overlaps reserved test')
 new_fps={}
 for name in NEW:
  s=set()
  for row,decision in pairs(name):s.add(fingerprint(model_features(row)))
  new_fps[name]=s
 new_cross=new_fps['ssh_ftp_sorted_replay']&new_fps['slowloris_sorted_replay']
 OUT.mkdir(parents=True);streams={s:(OUT/(s+'.jsonl')).open('x',encoding='utf8',newline='\n') for s in old_sets}
 counts={s:Counter() for s in streams};exclusions=Counter();finalsets={s:set() for s in streams};ids=set()
 try:
  for split in streams:
   with (OLD/(split+'.jsonl')).open(encoding='utf8') as f:
    for line in f:
     r=json.loads(line);ids.add(r['row_id']);counts[split][r['source_family']]+=1;finalsets[split].add(fingerprint(r['features']))
     streams[split].write(json.dumps(r,separators=(',',':'),allow_nan=False)+'\n')
  for name,split in NEW.items():
   opposite='validation' if split=='train' else 'train'
   for row,d in pairs(name):
    features=model_features(row);fp=fingerprint(features);reason=None
    if fp in testset:reason='matches_reserved_test'
    elif fp in old_sets[opposite] or fp in new_cross:reason='cross_development_split_exact_vector'
    elif fp in old_labels[split] and old_labels[split][fp]!={1}:reason='same_split_conflicting_binary_label'
    if reason:exclusions[name+':'+reason]+=1;continue
    ident=name+':'+row['flow_id']
    if ident in ids:raise ValueError('Duplicate identity')
    ids.add(ident);counts[split][d['source_family']]+=1;finalsets[split].add(fp)
    streams[split].write(json.dumps({'row_id':ident,'source_capture':name,'source_family':d['source_family'],'label':1,'features':features},separators=(',',':'),allow_nan=False)+'\n')
  for s in streams.values():s.close()
  if finalsets['train']&finalsets['validation'] or (finalsets['train']|finalsets['validation'])&testset:raise ValueError('Cross-split exact vector remains')
  result={'state':'frozen_expanded_development_only_source_labels','contract':old['contract'],'feature_names':old['feature_names'],
    'partitions':{s:{'path':s+'.jsonl','sha256':sha(OUT/(s+'.jsonl')),'rows':sum(counts[s].values()),'source_families':dict(counts[s])} for s in counts},
    'excluded_new_rows':dict(exclusions),'old_development_freeze_sha256':sha(OLD/'development_freeze.json'),
    'overlap_preflight_sha256':sha(EXTRA/'expanded_capture_overlap_v2.json'),'source_raw_hashes':source_hashes,
    'new_reviews':{n:sha(EXTRA/(n+'_packet_review_summary.json')) for n in NEW},'prepare_code_sha256':sha(Path(__file__)),
    'cross_train_validation_exact_vectors':0,'cross_development_test_exact_vectors':0,
    'new_capture_opposite_split_tuple_time_overlaps':0,'fresh_test_scored':False,'final_test_frozen':False,
    'source_labels_independently_verified':False,'release_gate_passed':False,'production_approved':False,
    'limitations':['Source-rule checks are not independent proof of every label.',
     'Test features were inspected for overlap before development freeze; no test model outcome was used.',
     'All development captures come from the same simulated testbed; campaign independence remains unverified.',
     'Quarantined and overlap-excluded flows are excluded and can change observed distributions.',
     'The fresh test remains provisional until source packet labels and support are verified.']}
  (OUT/'development_freeze.json').write_text(json.dumps(result,indent=2),encoding='utf8');print(json.dumps(result,indent=2),flush=True)
 except Exception as e:
  for s in streams.values():
   if not s.closed:s.close()
  (OUT/'FAILED_PREPARATION.json').write_text(json.dumps({'state':'failed','error':str(e)},indent=2));raise
if __name__=='__main__':main()
