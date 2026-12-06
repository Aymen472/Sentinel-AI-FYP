"""One frozen external test. No fit, threshold selection, or feature invention."""
import hashlib
import json
import sqlite3
from collections import Counter
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from evaluate_known_groups import sha256

ROOT=Path(__file__).resolve().parent
RUN=ROOT/'runs/external_ddos2019_portmap_v1'
DATA=ROOT/'data/external_ddos2019_portmap_v1/Portmap.csv'
def dump(path,obj):path.write_text(json.dumps(obj,indent=2,allow_nan=False),encoding='utf-8')
def summarize(counts):
    tn,fp,fn,tp=[counts[k] for k in ['tn','fp','fn','tp']]
    div=lambda a,b:a/b if b else None
    return {'tn':tn,'fp':fp,'fn':fn,'tp':tp,'rows':tn+fp+fn+tp,'accuracy':div(tn+tp,tn+fp+fn+tp),'attack_recall':div(tp,tp+fn),'attack_precision':div(tp,tp+fp),'false_positive_rate':div(fp,fp+tn)}
def main():
    if (RUN/'TEST_STARTED.json').exists():raise RuntimeError('Test already started; preserve consumed evidence, do not silently rerun')
    protocol=json.loads((RUN/'protocol.json').read_text());config=protocol['frozen_config']
    assert sha256(DATA)==protocol['mirror_lfs_sha256']
    assert sha256(ROOT/'runs/cicids_targeted_development_v1/candidate_config.json')==protocol['config_sha256']
    features=config['features'];head=pd.read_csv(DATA,nrows=1000,low_memory=False);head.columns=head.columns.str.strip()
    if head.columns.duplicated().any():raise ValueError('Ambiguous duplicate column names')
    missing=sorted(set(features+['Label'])-set(head.columns))
    if missing:raise ValueError('Missing required features: '+str(missing))
    duration=pd.to_numeric(head['Flow Duration'],errors='coerce')
    pkts=pd.to_numeric(head['Total Fwd Packets'],errors='coerce')+pd.to_numeric(head['Total Backward Packets'],errors='coerce')
    rate=pd.to_numeric(head['Flow Packets/s'],errors='coerce')
    mask=(duration>0)&(pkts>0)&(rate>0)&np.isfinite(rate)
    relative=np.abs(rate[mask]-pkts[mask]*1e6/duration[mask])/(pkts[mask]*1e6/duration[mask])
    if not len(relative) or float(relative.median())>.001:raise ValueError('Duration/rate microsecond consistency check failed; no scoring')
    dump(RUN/'schema_audit.json',{'required_features':len(features),'missing':missing,'source_columns':head.columns.tolist(),'duration_rate_check_rows':len(relative),'median_relative_error':float(relative.median()),'time_unit_consistent_with_microseconds':True,'exact_extractor_version_parity_verified':False})
    models=[]
    for item in config['models']:
        path=ROOT/item['path'];assert sha256(path)==item['sha256'];models.append((joblib.load(path),item['weight']))
    dbpath=ROOT/'runs/cicids_known_groups_v1/duplicate_index.sqlite'
    db=sqlite3.connect(dbpath.as_uri()+'?mode=ro',uri=True)
    dump(RUN/'TEST_STARTED.json',{'protocol_sha256':sha256(RUN/'protocol.json'),'script_sha256':sha256(Path(__file__)),'threshold':config['threshold'],'models_verified':True,'model_fit_called':False})
    total=Counter();all_counts=Counter();novel_counts=Counter();unique_novel_counts=Counter();families={};rejected=Counter();seen=set();timestamps=[]
    for chunk in pd.read_csv(DATA,chunksize=20000,low_memory=False):
        chunk.columns=chunk.columns.str.strip();total['raw_rows']+=len(chunk)
        labels=chunk['Label'].fillna('').astype(str).str.strip()
        values=chunk[features].apply(pd.to_numeric,errors='coerce').to_numpy(dtype='<f8')
        valid=np.isfinite(values).all(axis=1)&labels.ne('').to_numpy()
        rejected.update(labels[~valid].replace('','<missing label>').tolist())
        total['rejected_rows']+=int((~valid).sum())
        values=values[valid];labels=labels[valid].to_numpy();values[values==0]=0
        if not len(values):continue
        sigs=[hashlib.sha256(row.tobytes()).digest() for row in values]
        overlaps=np.asarray([db.execute('SELECT 1 FROM features WHERE key=?',(sig,)).fetchone() is not None for sig in sigs])
        unique=[]
        for sig in sigs:unique.append(sig not in seen);seen.add(sig)
        unique=np.asarray(unique);total['prior_cicids_feature_overlap']+=int(overlaps.sum());total['within_file_duplicate_rows']+=int((~unique).sum())
        X=values.astype(np.float32)
        if not np.isfinite(X).all():raise ValueError('Float32 overflow; stop instead of changing preprocessing')
        scores=None
        for model,weight in models:
            part=weight*model.predict_proba(X)[:,list(model.classes_).index(1)]
            scores=part if scores is None else scores+part
        predicted=np.asarray(scores,dtype=np.float64)>=config['threshold']
        benign=labels=='BENIGN'
        for mask,counts in [(np.ones(len(labels),bool),all_counts),(~overlaps,novel_counts),(~overlaps&unique,unique_novel_counts)]:
            counts.update(tn=int((mask&benign&~predicted).sum()),fp=int((mask&benign&predicted).sum()),fn=int((mask&~benign&~predicted).sum()),tp=int((mask&~benign&predicted).sum()))
        for name in np.unique(labels):
            f=families.setdefault(str(name),Counter());m=labels==name
            f.update(rows=int(m.sum()),predicted_attack=int(predicted[m].sum()),nonoverlap_rows=int((m&~overlaps).sum()),nonoverlap_predicted_attack=int(predicted[m&~overlaps].sum()))
        if 'Timestamp' in chunk:
            timestamps += [str(chunk['Timestamp'].iloc[0]),str(chunk['Timestamp'].iloc[-1])]
        print('Scored source rows',total['raw_rows'],flush=True)
    db.close()
    for name,f in families.items():f['attack_recall']=f['predicted_attack']/f['rows'] if name!='BENIGN' else None
    result={'scope':protocol['scope'],'threshold':config['threshold'],'source':protocol['file'],'mirror_revision':protocol['revision'],'counts':dict(total),'rejected_by_label':dict(rejected),'valid_rows':summarize(all_counts),'excluding_prior_cicids_overlap':summarize(novel_counts),'excluding_prior_overlap_and_internal_duplicates':summarize(unique_novel_counts),'source_family_results':families,'boundary_timestamp_strings':timestamps,'capture_duration_verified':False,'false_alerts_per_24h':None,'test_consumed':True,'model_changed':False,'threshold_changed':False,'provenance_limit':'Mirror LFS checksum verified; official original checksum not independently verified. Exact extractor build equivalence not established.'}
    dump(RUN/'results.json',result)
    m=result['valid_rows'];fmt=lambda x:'N/A' if x is None else f'{x:.4%}'
    text=f'''# Frozen external CICDDoS2019 Portmap check

This is a limited external transfer check, conditional on mirror provenance and feature compatibility. It is not independent proof of all-family/live-network reliability.

- Complete file: `{protocol['file']}`, selected by size before labels/predictions.
- Mirror: `{protocol['mirror']}` at `{protocol['revision']}`. Entire file SHA256 matches mirror LFS metadata; official-source identity not independently verified.
- Required features: 79 present; duration/rate consistency supports microsecond units. Exact CICFlowMeter build parity remains unverified.
- Frozen threshold: {config['threshold']}. No model fitting, feature replacement, or threshold tuning.
- Raw rows: {total['raw_rows']}; rejected nonfinite/nonnumeric/unlabeled rows: {total['rejected_rows']}.
- Valid-row accuracy: {fmt(m['accuracy'])}; attack recall: {fmt(m['attack_recall'])}; attack precision: {fmt(m['attack_precision'])}; FPR: {fmt(m['false_positive_rate'])}.
- False-positive flows: {m['fp']}; missed attacks: {m['fn']}.
- Prior CICIDS exact-feature overlaps: {total['prior_cicids_feature_overlap']}; intra-file repeated feature rows: {total['within_file_duplicate_rows']}.

## Source labels

'''
    for n,f in families.items():text+=f"- {n}: {f['rows']} rows; predicted attack {f['predicted_attack']}; attack recall {fmt(f['attack_recall'])}.\n"
    text+='\n## Limits\n\nRejected rows are excluded from metrics and counted by label in results.json. Overlap-excluded and duplicate-excluded sensitivity metrics are also saved. No 50-alerts/day claim: this is one attack-file capture, not verified 24-hour traffic. Bot and DoS Hulk are not independently certified by this check. This file is now consumed test evidence; future tuning must not turn it into a purported untouched test. CSE adaptation was not extended.\n\nDataset citation: Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak, Ali A. Ghorbani, Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy, IEEE ICCST, 2019. https://www.unb.ca/cic/datasets/ddos-2019.html\n'
    (ROOT/'reports/phase2_external_ddos2019_portmap.md').write_text(text,encoding='utf-8')
    print(json.dumps(m,indent=2),flush=True)

if __name__=='__main__':main()
