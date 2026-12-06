"""Post-evaluation ambiguity diagnostic; does not fit or select any model."""
from pathlib import Path
import json
import numpy as np
import pandas as pd
import train_cicids_domain_adapt_v1 as b
root=Path(__file__).resolve().parent
run=root/'runs/infiltration_v2b'
config=json.loads((run/'frozen_config.json').read_text(encoding='utf-8'))
f=config['features']; aliases=b.load_feature_map()
files={'march1_development':b.TEST_2018,'feb28_evaluated_test':root/'data/cse_infiltration_v2/reserved_test/Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv'}
tables={}; summaries={}
for name,path in files.items():
 parts=[]; rows=0; headers=0
 for chunk in pd.read_csv(path,chunksize=25000,low_memory=False):
  headers+=int(chunk.Label.astype(str).str.strip().str.lower().eq('label').sum())
  X,y,_=b.canonical_external(chunk,f,aliases); X=X.astype('float64')
  h1=pd.util.hash_pandas_object(X,index=False).to_numpy()
  h2=pd.util.hash_pandas_object(X.iloc[:,::-1],index=False).to_numpy()
  parts.append(pd.DataFrame({'h1':h1,'h2':h2,'y':y}).groupby(['h1','h2','y']).size())
  rows+=len(y)
 tab=pd.concat(parts).groupby(level=[0,1,2]).sum().unstack('y',fill_value=0).reindex(columns=[0,1],fill_value=0)
 amb=(tab[0]>0)&(tab[1]>0); min_errors=int(tab.min(axis=1).sum())
 summaries[name]={'rows':rows,'header_rows_removed':headers,'unique_double_hash_signatures':len(tab),'ambiguous_signatures':int(amb.sum()),'rows_in_ambiguous_signatures':int(tab.loc[amb].sum().sum()),'benign_rows_in_ambiguous_signatures':int(tab.loc[amb,0].sum()),'attack_rows_in_ambiguous_signatures':int(tab.loc[amb,1].sum()),'minimum_errors_from_identical_inputs':min_errors,'maximum_accuracy_from_identical_input_bound':1-min_errors/rows}
 tables[name]=tab
 print(name,json.dumps(summaries[name]),flush=True)
a=tables['march1_development']; t=tables['feb28_evaluated_test']; joined=t.join(a,how='inner',lsuffix='_test',rsuffix='_dev')
summaries['cross_day']={'shared_signatures':len(joined),'test_rows_with_shared_signature':int(joined[['0_test','1_test']].sum().sum()) if '0_test' in joined else None}
# pandas suffixes yield string names for integer label columns.
print('Joined columns',list(joined.columns),flush=True)
if '0_dev' in joined:
 benign_only=(joined['0_dev']>0)&(joined['1_dev']==0)
 attack_only=(joined['1_dev']>0)&(joined['0_dev']==0)
 summaries['cross_day'].update({'test_attack_rows_matching_development_benign_only':int(joined.loc[benign_only,'1_test'].sum()),'test_benign_rows_matching_development_attack_only':int(joined.loc[attack_only,'0_test'].sum())})
summaries['interpretation']='Diagnostic on current processed numeric features after nonfinite-to-zero cleaning. Identical feature inputs may hide real session/host differences; conflicting labels alone do not prove annotation errors. Two 64-bit fingerprints with reversed feature order reduce hash-collision risk. This audit is post-evaluation and may inform development only; no model or threshold changed.'
(run/'feature_label_ambiguity.json').write_text(json.dumps(summaries,indent=2),encoding='utf-8')
