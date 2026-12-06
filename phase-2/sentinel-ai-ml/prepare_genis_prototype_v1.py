"""Freeze a transparent, source-labelled prototype experiment; not release approval."""
import csv,hashlib,json,sys
from collections import Counter,defaultdict
from datetime import datetime,timezone
from decimal import Decimal
from pathlib import Path
from zipfile import ZipFile
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parents[1]
ROOT=PROJECT/'phase-2/module2_release_gate_v1/genis_assessment_v1'
HIST=Path('C:/Users/Faezah/Documents/Codex/2026-10-31/hy/work')
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(HIST/'labelled_contract_v1'));sys.path.insert(0,str(HIST/'extractor_candidate_v1'))
from audit_development_v1 import matches
from extractor import model_features,CONTRACT
from split_gate import fingerprint
from feature_names import FEATURES
RUN=HERE/'runs/genis_candidate_prototype_v1'
SOURCES={'admin_replay':('train','BENIGN'), 'smb_sorted_replay':('train',None),
 'background_sorted_replay':('validation','BENIGN'),'ssh_sorted_replay':('validation',None),
 'hulk_sorted_replay_retry_v1':('test',None),'user_sorted_replay':('test','BENIGN')}
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def main():
 if RUN.exists():raise FileExistsError('Preserving prior experiment')
 data=ROOT/'reserved_candidates_v1/overlap_filtered_candidates_v1'
 manifest=json.loads((data/'manifest.json').read_text())
 if manifest['shared_exact_feature_vectors_development_test']!=0:raise ValueError('Overlap filter did not pass')
 with ZipFile(ROOT/'0-info.zip') as z:rules=list(csv.DictReader(z.read('0-info/genis-ground-truth.csv').decode('utf-8-sig').splitlines()))
 for r in rules:r['start']=Decimal(r['StartTime']);r['end']=Decimal(r['LastTime'])
 for name in SOURCES:
  if sha(data/(name+'.jsonl'))!=manifest['captures'][name]['sha256']:raise ValueError('Input checksum mismatch')
 summaries=json.loads((ROOT/'label_proposals_v1/summary.json').read_text())
 for name in list(SOURCES)[:4]:
  p=ROOT/'label_proposals_v1'/(name+'.jsonl');review=ROOT/'packet_label_review_v1'/(name+'.jsonl');rs=json.loads((ROOT/'packet_label_review_v1'/(name+'_summary.json')).read_text())
  if sha(p)!=summaries['captures'][name]['file_sha256'] or sha(review)!=rs['review_sha256']:raise ValueError('Label/review checksum mismatch')
 RUN.mkdir(parents=True);counts={s:Counter() for s in ('train','validation','test')}; seenids=set();fps=defaultdict(set);test_conflicts=defaultdict(set)
 streams={s:(RUN/(s+'.jsonl')).open('x',encoding='utf8',newline='\n') for s in counts}
 try:
  for name,(split,normal) in SOURCES.items():
   decisions={}; reviews={}
   if split!='test':
    for line in (ROOT/'label_proposals_v1'/(name+'.jsonl')).read_text(encoding='utf8').splitlines():
     d=json.loads(line);decisions[d['flow_id']]=d
    for line in (ROOT/'packet_label_review_v1'/(name+'.jsonl')).read_text(encoding='utf8').splitlines():
     d=json.loads(line);reviews[d['flow_id']]=d
   n=0
   with (data/(name+'.jsonl')).open(encoding='utf8') as inp:
    for line in inp:
     row=json.loads(line);fid=row['flow_id'];key=name+':'+fid
     if key in seenids:raise ValueError('Duplicate identity')
     seenids.add(key);label=None
     if split!='test':
      d=decisions.get(fid);r=reviews.get(fid)
      if d is None or r is None:raise ValueError('Missing review identity')
      if d['disposition']!='candidate':continue
      expected='publisher_benign_capture_day_and_no_attack_rule_corroborated' if normal else 'packet_rule_corroborated'
      if r['packet_review']!=expected:continue
      label=d['candidate_label']
     else:
      dt=datetime.fromisoformat(row['timestamp']);delta=dt-datetime(1970,1,1,tzinfo=timezone.utc)
      lo=Decimal(delta.days*86400+delta.seconds)+Decimal(delta.microseconds)/1000000
      hi=lo+Decimal(row['flow_duration'])/1000000+Decimal('0.000001')
      overlap=[r for r in rules if (matches(row,r,False) or matches(row,r,True)) and lo<=r['end'] and hi>=r['start']]
      full=[r for r in overlap if lo>=r['start'] and hi<=r['end']]
      if normal:
       if dt.date().isoformat()=='2025-02-07' and datetime.fromtimestamp(float(hi),timezone.utc).date().isoformat()=='2025-02-07' and not overlap:label='BENIGN'
      elif overlap and len({r['Label'] for r in overlap})==1 and full and len(full)==len(overlap):label=full[0]['Label']
     if not label:continue
     features=model_features(row);fp=fingerprint(features);fps[split].add(fp)
     if split=='test':test_conflicts[fp].add('BENIGN' if label=='BENIGN' else 'ATTACK')
     item={'row_id':key,'source_capture':name,'source_family':label,'label':0 if label=='BENIGN' else 1,'features':features}
     streams[split].write(json.dumps(item,allow_nan=False,separators=(',',':'))+'\n');counts[split][label]+=1;n+=1
   print(name,split,n,flush=True)
  for s in streams:streams[s].close()
  for a,b in [('train','validation'),('train','test'),('validation','test')]:
   if fps[a]&fps[b]:raise ValueError('Exact vector leakage remains')
  for split in counts:
   if counts[split].get('BENIGN',0)==0 or sum(v for k,v in counts[split].items() if k!='BENIGN')==0:raise ValueError('Both classes required')
  conflicts=sum(len(v)>1 for v in test_conflicts.values())
  report={'state':'frozen_prototype_experiment_only','contract':CONTRACT,'feature_names':[x for x,_ in FEATURES],
    'capture_assignments':{name:s for name,(s,_) in SOURCES.items()},'rows_and_source_labels':{s:dict(c) for s,c in counts.items()},
    'partitions':{s:{'path':s+'.jsonl','sha256':sha(RUN/(s+'.jsonl')),'rows':sum(counts[s].values())} for s in counts},
    'source_filtered_manifest_sha256':sha(data/'manifest.json'),'ground_truth_archive_sha256':sha(ROOT/'0-info.zip'),
    'preparation_code_sha256':sha(Path(__file__)),'cross_split_exact_vector_overlap':0,
    'test_within_split_binary_feature_conflicts':conflicts,'training_and_threshold_selection':'training and validation only; test scored after model and threshold frozen',
    'test_features_and_source_labels_inspected_before_freeze':True,'test_model_scores_inspected':False,
    'global_verified_release_gate_passed':False,'label_verified':False,'campaign_independence_verified':False,'production_approved':False,
    'limitations':['Source labels are provisional publisher-based labels, not independently verified.',
     'Capture separation does not establish independent campaigns; all captures come from one synthetic CyberRange.',
     'Test shares features internally across source-proposed BENIGN and ATTACK cases; retained and disclosed.',
     'Overlapping development/test vectors were filtered before freeze; exclusions can bias test evaluation.',
     'Test labels/features were inspected for integrity before freeze; this is not blind external validation.',
     'Default original family support gate did not pass; binary prototype has narrow scenario coverage.']}
  (RUN/'partition_freeze.json').write_text(json.dumps(report,indent=2),encoding='utf8');print(json.dumps({k:report[k] for k in ('state','rows_and_source_labels','cross_split_exact_vector_overlap','test_within_split_binary_feature_conflicts','production_approved')},indent=2))
 except Exception as e:
  for stream in streams.values():
   if not stream.closed:stream.close()
  (RUN/'FAILED_PREPARATION.json').write_text(json.dumps({'state':'failed','error':str(e)},indent=2),encoding='utf8');raise
if __name__=='__main__':main()
