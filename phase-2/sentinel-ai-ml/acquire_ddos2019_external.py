"""Acquire a prespecified complete external CSV; do not access predictions."""
import json
from pathlib import Path
import requests
from evaluate_known_groups import sha256

ROOT=Path(__file__).resolve().parent
OUT=ROOT/'runs/external_ddos2019_portmap_v1'
DATA=ROOT/'data/external_ddos2019_portmap_v1'
REPO='baalajimaestro/CICDDoS2019'
FILE='03-11/Portmap.csv'
def main():
    if OUT.exists():raise RuntimeError('Preserve frozen run')
    config_path=ROOT/'runs/cicids_targeted_development_v1/candidate_config.json'
    config=json.loads(config_path.read_text())
    for item in config['models']:assert sha256(ROOT/item['path'])==item['sha256']
    r=requests.get('https://huggingface.co/api/datasets/'+REPO,timeout=45);r.raise_for_status();revision=r.json()['sha']
    r=requests.get(f'https://huggingface.co/api/datasets/{REPO}/tree/{revision}/03-11',timeout=45);r.raise_for_status()
    listing=r.json();entry=next(x for x in listing if x['path']==FILE)
    OUT.mkdir(parents=True);DATA.mkdir(parents=True)
    protocol={'scope':'Limited external Portmap/DDoS check; not Bot, DoS Hulk, all DDoS or 24h deployment certification',
        'dataset_origin':'https://www.unb.ca/cic/datasets/ddos-2019.html','mirror':REPO,'revision':revision,'file':FILE,
        'selection_rule':'Smallest complete .csv in mirror 03-11 listing, selected by file size before labels/predictions; no outcome-based file switching',
        'mirror_listing':listing,'expected_bytes':entry['size'],'mirror_lfs_sha256':entry['lfs']['oid'],
        'official_checksum_identity_verified':False,'config_sha256':sha256(config_path),'frozen_config':config,
        'preprocessing':'Strip column names, require all 79 original features exactly; reject and count nonnumeric/nonfinite rows (no invented features or target-driven corrections)',
        'labels':'BENIGN -> normal; nonempty other source labels -> attack; empty labels rejected; report each observed source family',
        'overlap':'Report all valid rows and a sensitivity analysis excluding exact normalized float64 feature vectors appearing anywhere in prior CICIDS2017 cache; count intra-file duplicates',
        'threshold_tuning':False,'model_refitting':False,'daily_alerts':'Observed false-positive flows for this file; no full-day extrapolation from a partial attack capture',
        'compatibility_scope':'Schema plus official CICFlowMeter-V3 provenance; exact extractor build/PCAP parity not established, so transfer result remains conditional on that limitation',
        'test_consumed':False}
    (OUT/'protocol.json').write_text(json.dumps(protocol,indent=2),encoding='utf-8')
    url=f'https://huggingface.co/datasets/{REPO}/resolve/{revision}/{FILE}'
    path=DATA/'Portmap.csv';total=0
    with requests.get(url,stream=True,timeout=(30,90)) as response:
        response.raise_for_status()
        with path.open('wb') as handle:
            for block in response.iter_content(1024*1024):
                if block:handle.write(block);total+=len(block)
                if total>entry['size']:raise ValueError('Unexpected download size')
                if total and total%(10*1024*1024)==0:print('Downloaded MB',total//(1024*1024),flush=True)
    digest=sha256(path)
    assert total==entry['size'] and digest==entry['lfs']['oid']
    (OUT/'download_verified.json').write_text(json.dumps({'bytes':total,'sha256':digest,'mirror_checksum_matched':True,'official_checksum_verified':False,'path':str(path)},indent=2),encoding='utf-8')
    print('Complete file downloaded and mirror SHA256 verified.',flush=True)

if __name__=='__main__':main()
