"""Retrospective binary evaluation with session/duplicate component separation.

Reads the complete cleaned CSV. Numerical data and key indexes live on disk.
Retains one record per identical feature vector. Components join sessions which
share feature vectors. Rare families are training-only, reported explicitly.
"""
import argparse
from array import array
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix

ROOT = Path(__file__).resolve().parent
EXCLUDE = {'Flow ID', 'Source IP', 'Destination IP', 'Timestamp', 'Label', 'Fwd Header Length.1'}
SEED = 42


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2), encoding='utf-8')


def sha256(path):
    value = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(8 * 1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


class Components:
    def __init__(self):
        self.parent = array('i')
        self.size = array('i')

    def add(self):
        index = len(self.parent)
        self.parent.append(index)
        self.size.append(1)
        return index

    def find(self, index):
        while self.parent[index] != index:
            self.parent[index] = self.parent[self.parent[index]]
            index = self.parent[index]
        return index

    def join(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            if self.size[a] < self.size[b]:
                a, b = b, a
            self.parent[b] = a
            self.size[a] += self.size[b]


def build_cache(source, output):
    db = sqlite3.connect(str(output / 'duplicate_index.sqlite'))
    components = Components()
    session_ids, targets = array('i'), array('h')
    names = []
    stats = Counter()
    date_cache = {}
    try:
        db.execute('PRAGMA cache_size=-32768')
        db.execute('CREATE TABLE sessions (key BLOB PRIMARY KEY, sid INTEGER) WITHOUT ROWID')
        db.execute('CREATE TABLE features (key BLOB PRIMARY KEY, sid INTEGER, label INTEGER) WITHOUT ROWID')
        with (output / 'features.float64').open('wb') as binary:
            feature_names = None
            for chunk in pd.read_csv(source, chunksize=25000, low_memory=False):
                chunk.columns = chunk.columns.str.strip()
                if feature_names is None:
                    feature_names = [c for c in chunk.columns if c not in EXCLUDE]
                    if not feature_names:
                        raise ValueError('No features found')
                values = chunk[feature_names].apply(pd.to_numeric, errors='raise').to_numpy(dtype='<f8')
                if not np.isfinite(values).all():
                    raise ValueError('Missing/infinite numeric values; audit source first')
                values[values == 0] = 0.0
                labels = chunk['Label'].astype(str).str.strip().str.replace('\x96', '-', regex=False)
                metadata = chunk[['Source IP', 'Destination IP', 'Timestamp']].astype(str).to_numpy()
                sp = chunk['Source Port'].to_numpy()
                dp = chunk['Destination Port'].to_numpy()
                proto = chunk['Protocol'].to_numpy()
                keep = []
                for i, (label, meta) in enumerate(zip(labels, metadata)):
                    if label in {'', 'nan', 'None'}:
                        raise ValueError('Invalid label')
                    if label not in names:
                        names.append(label)
                    code = names.index(label)
                    raw_date = meta[2].strip().split()[0]
                    if raw_date not in date_cache:
                        date_cache[raw_date] = datetime.strptime(raw_date, '%d/%m/%Y').date().isoformat()
                    # Conservative session proxy: bidirectional 5-tuple within
                    # the capture date. Reused tuples within that day stay together.
                    endpoints = sorted([
                        (meta[0].strip(), int(float(sp[i]))),
                        (meta[1].strip(), int(float(dp[i]))),
                    ])
                    session = [date_cache[raw_date], endpoints, int(float(proto[i]))]
                    key = hashlib.sha256(json.dumps(session, separators=(',', ':')).encode()).digest()
                    found = db.execute('SELECT sid FROM sessions WHERE key=?', (key,)).fetchone()
                    if found is None:
                        sid = components.add()
                        db.execute('INSERT INTO sessions VALUES (?,?)', (key, sid))
                    else:
                        sid = found[0]
                    signature = hashlib.sha256(values[i].tobytes()).digest()
                    previous = db.execute('SELECT sid,label FROM features WHERE key=?', (signature,)).fetchone()
                    if previous is not None:
                        if previous[1] != code:
                            raise ValueError('Identical feature vectors have conflicting labels')
                        components.join(sid, previous[0])
                        stats['duplicate_feature_rows_removed'] += 1
                        continue
                    db.execute('INSERT INTO features VALUES (?,?,?)', (signature, sid, code))
                    keep.append(i)
                    session_ids.append(sid)
                    targets.append(code)
                if keep:
                    values[keep].tofile(binary)
                stats['source_rows'] += len(chunk)
                db.commit()
                print(f"Indexed {stats['source_rows']:,} rows", flush=True)
        groups = np.fromiter((components.find(s) for s in session_ids), dtype=np.int32, count=len(session_ids))
        target = np.asarray(targets, dtype=np.int16)
        np.save(output / 'groups.npy', groups)
        np.save(output / 'labels.npy', target)
        stats['unique_feature_rows'] = len(target)
        stats['sessions'] = len(components.parent)
        stats['connected_groups'] = len(np.unique(groups))
        dump(output / 'cache_metadata.json', {'counts': dict(stats), 'features': feature_names, 'classes': names})
        return feature_names, names, target, groups, dict(stats)
    finally:
        db.close()


def make_split(y, groups, names):
    unique, inverse = np.unique(groups, return_inverse=True)
    counts = np.zeros((len(unique), len(names)), dtype=np.int32)
    np.add.at(counts, (inverse, y), 1)
    presence = counts > 0
    group_counts = {name: int(presence[:, i].sum()) for i, name in enumerate(names)}
    rare = {i for i, name in enumerate(names) if group_counts[name] < 5}
    forced = presence[:, list(rare)].any(axis=1) if rare else np.zeros(len(unique), dtype=bool)
    if (~forced).sum() < 10:
        raise ValueError('Too few independent groups for three partitions')
    # Stratify whole components by their most frequent family. Assignment uses
    # only group membership and labels, never prediction performance.
    dominant = counts.argmax(axis=1)
    assignment = np.zeros(len(unique), dtype=np.int8)
    rng = np.random.default_rng(SEED)
    for family in range(len(names)):
        eligible = np.flatnonzero((dominant == family) & ~forced)
        rng.shuffle(eligible)
        if len(eligible) < 3:
            continue
        n_train = max(1, int(len(eligible) * .60))
        n_val = max(1, int(len(eligible) * .20))
        assignment[eligible[n_train:n_train + n_val]] = 1
        assignment[eligible[n_train + n_val:]] = 2
    # Mixed-family components may need a deterministic coverage repair. Never
    # move a component if that would erase another family's existing coverage.
    required = [i for i in range(len(names)) if i not in rare]
    group_coverage = np.asarray([presence[assignment == p].sum(axis=0) for p in range(3)])
    for family in required:
        for destination in range(3):
            if group_coverage[destination, family]:
                continue
            candidates = np.flatnonzero(presence[:, family] & ~forced & (assignment != destination))
            moved = False
            for candidate in candidates:
                origin = assignment[candidate]
                remaining = group_coverage[origin, required] - presence[candidate, required]
                if np.any(remaining < 1):
                    continue
                group_coverage[origin] -= presence[candidate]
                group_coverage[destination] += presence[candidate]
                assignment[candidate] = destination
                moved = True
                break
            if not moved:
                raise ValueError(f'{names[family]}: cannot obtain independent coverage in all partitions')
    partitions = {name: np.flatnonzero(assignment[inverse] == p)
                  for p, name in enumerate(['train', 'validation', 'test'])}
    coverage = {part: {name: int((y[idx] == i).sum()) for i, name in enumerate(names)} for part, idx in partitions.items()}
    for a, b in [('train', 'validation'), ('train', 'test'), ('validation', 'test')]:
        if np.intersect1d(groups[partitions[a]], groups[partitions[b]]).size:
            raise AssertionError('Cross-partition group overlap')
    for i, name in enumerate(names):
        if i not in rare and any(coverage[p][name] == 0 for p in partitions):
            raise ValueError(f'{name}: missing from a partition. Inspect group coverage; do not claim complete coverage.')
    for part, idx in partitions.items():
        if len(np.unique(y[idx] != names.index('BENIGN'))) != 2:
            raise ValueError(f'{part} does not contain both binary classes')
    return partitions, {'family_group_counts': group_counts, 'training_only_families': [names[i] for i in sorted(rare)], 'coverage': coverage}


def binary_metrics(y, predictions):
    tn, fp, fn, tp = map(int, confusion_matrix(y, predictions, labels=[0, 1]).ravel())
    def ratio(a, b):
        return a / b if b else 0.0
    return {'rows': len(y), 'accuracy': ratio(tn + tp, len(y)),
            'balanced_accuracy': (ratio(tp, tp + fn) + ratio(tn, tn + fp)) / 2,
            'macro_f1': (ratio(2 * tp, 2 * tp + fp + fn) + ratio(2 * tn, 2 * tn + fp + fn)) / 2,
            'attack_precision': ratio(tp, tp + fp), 'attack_recall': ratio(tp, tp + fn),
            'false_positive_rate': ratio(fp, fp + tn), 'false_negative_rate': ratio(fn, fn + tp),
            'false_alerts_per_1000_normal_flows': 1000 * ratio(fp, fp + tn),
            'tn': tn, 'fp': fp, 'fn': fn, 'tp': tp}


def choose_threshold(y, probabilities, min_recall, max_fpr):
    table = []
    for threshold in [i / 100 for i in range(5, 100, 5)]:
        row = binary_metrics(y, probabilities >= threshold)
        row['threshold'] = round(float(threshold), 2)
        table.append(row)
    eligible = [r for r in table if r['attack_recall'] >= min_recall and r['false_positive_rate'] <= max_fpr]
    if not eligible:
        return table, None
    best = max(eligible, key=lambda r: (r['macro_f1'], r['attack_recall'], -r['false_positive_rate']))
    return table, best


def predict(model, data, indices, features):
    values = []
    start = time.perf_counter()
    for offset in range(0, len(indices), 25000):
        frame = pd.DataFrame(data[indices[offset:offset + 25000]], columns=features)
        values.append(model.predict_proba(frame)[:, list(model.classes_).index(1)])
    return np.concatenate(values), time.perf_counter() - start


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, default=ROOT.parent / 'AI Sentinal' / 'data' / 'cleaned_combined.csv')
    parser.add_argument('--output', type=Path, default=ROOT / 'runs' / 'cicids_known_groups_v1')
    parser.add_argument('--train-cap', type=int, default=100000, help='Maximum training rows per binary class')
    parser.add_argument('--min-recall', type=float, default=0.90)
    parser.add_argument('--max-fpr', type=float, default=0.01)
    parser.add_argument('--reuse-cache', action='store_true', help='Resume this interrupted run before any model/test results exist')
    args = parser.parse_args()
    if args.output.exists() and not args.reuse_cache:
        parser.error('Output folder already exists. Keep previous runs; choose a new --output for a documented rerun.')
    if not args.source.is_file() or args.train_cap < 1:
        parser.error('Source must exist and train-cap must be positive')
    if not (0 < args.min_recall <= 1 and 0 <= args.max_fpr < 1):
        parser.error('Recall/FPR constraints are outside valid ranges')
    # Source + SQLite index + feature cache require several GB.
    if shutil.disk_usage(args.source.parent).free < 8 * 1024**3:
        parser.error('At least 8 GB free disk space is required for this audit run')
    if args.reuse_cache:
        if not (args.output / 'cache_metadata.json').exists() or (args.output / 'manifest.json').exists() or (args.output / 'validation_thresholds.json').exists():
            parser.error('Reuse is allowed only after indexing and before model/validation/test results exist')
    args.output.mkdir(parents=True, exist_ok=args.reuse_cache)
    output = args.output
    dump(output / 'protocol.json', {'source': str(args.source.resolve()), 'seed': SEED,
        'minimum_validation_attack_recall': args.min_recall, 'maximum_validation_false_positive_rate': args.max_fpr,
        'session_proxy': 'bidirectional IP/port/protocol tuple plus capture date; linked by exact feature duplicates',
        'scope': 'Retrospective known-family development benchmark, not an unseen-day or external deployment guarantee.'})
    print('Hashing source and indexing data. This may take several minutes.', flush=True)
    fingerprint = sha256(args.source)
    if args.reuse_cache:
        metadata = json.loads((output / 'cache_metadata.json').read_text(encoding='utf-8'))
        features, names, stats = metadata['features'], metadata['classes'], metadata['counts']
        y = np.load(output / 'labels.npy')
        groups = np.load(output / 'groups.npy')
        expected_bytes = len(y) * len(features) * 8
        if (output / 'features.float64').stat().st_size != expected_bytes or len(groups) != len(y):
            raise ValueError('Incomplete cache')
        print('Reusing completed index:', len(y), 'unique records', flush=True)
    else:
        features, names, y, groups, stats = build_cache(args.source, output)
    partitions, coverage = make_split(y, groups, names)
    dump(output / 'split_coverage.json', coverage)
    np.savez_compressed(output / 'split_indices.npz', **partitions)
    data = np.memmap(output / 'features.float64', dtype='<f8', mode='r', shape=(len(y), len(features)))
    binary = (y != names.index('BENIGN')).astype(np.int8)
    rng = np.random.default_rng(SEED)
    training = []
    for label in (0, 1):
        candidates = partitions['train'][binary[partitions['train']] == label]
        training.extend(rng.choice(candidates, min(len(candidates), args.train_cap), replace=False).tolist())
    training = np.asarray(training, dtype=np.int64)
    # Preserve available rare-family training examples despite the binary cap.
    rare_codes = [names.index(name) for name in coverage['training_only_families']]
    rare_rows = partitions['train'][np.isin(y[partitions['train']], rare_codes)]
    training = np.unique(np.concatenate([training, rare_rows]))
    rng.shuffle(training)
    np.save(output / 'training_sample_indices.npy', training)
    print('Training rows:', len(training), 'Validation:', len(partitions['validation']), 'Test:', len(partitions['test']), flush=True)
    model = RandomForestClassifier(n_estimators=100, class_weight='balanced', random_state=SEED, n_jobs=4)
    start = time.perf_counter()
    model.fit(pd.DataFrame(data[training], columns=features), binary[training])
    training_seconds = time.perf_counter() - start
    validation = partitions['validation']
    probabilities, _ = predict(model, data, validation, features)
    table, best = choose_threshold(binary[validation], probabilities, args.min_recall, args.max_fpr)
    dump(output / 'validation_thresholds.json', table)
    if best is None:
        dump(output / 'status.json', {'status': 'validation_failed', 'reason': 'No threshold meets the predeclared recall and false-positive requirements. Test remains unevaluated.'})
        print('VALIDATION FAILED. No threshold is approved; test was not evaluated.', flush=True)
        return
    threshold = best['threshold']
    # Freeze artifacts before computing test predictions.
    joblib.dump(model, output / 'random_forest_binary.pkl')
    manifest = {'status': 'experimental_known_family', 'source_sha256': fingerprint, 'features': features,
        'model_file': 'random_forest_binary.pkl', 'model_sha256': sha256(output / 'random_forest_binary.pkl'),
        'classes': {'0': 'BENIGN', '1': 'ATTACK'}, 'threshold': threshold,
        'comparison': 'attack_score >= threshold', 'score_is_calibrated': False,
        'python': platform.python_version(), 'numpy': np.__version__, 'pandas': pd.__version__, 'sklearn': sklearn.__version__,
        'training_only_families': coverage['training_only_families']}
    dump(output / 'manifest.json', manifest)
    test = partitions['test']
    probabilities, seconds = predict(model, data, test, features)
    predictions = probabilities >= threshold
    result = binary_metrics(binary[test], predictions)
    family_detection = {}
    for code, name in enumerate(names):
        mask = y[test] == code
        if name != 'BENIGN' and mask.any():
            family_detection[name] = {'support': int(mask.sum()), 'attack_recall': float(predictions[mask].mean())}
    report = {'scope': 'Retrospective duplicate/session-separated known-family evaluation. One retained row per identical feature vector; prevalence is after deduplication. Not a pristine external test.',
        'source_audit': stats, 'coverage': coverage, 'training_seconds': training_seconds,
        'threshold': threshold, 'validation_selected': best, 'test': result,
        'test_attack_recall_by_family': family_detection, 'batch_prediction_seconds': seconds,
        'batch_rows_per_second': len(test) / seconds,
        'limitations': ['Capture-specific patterns may remain across partitions.', 'No test evidence for training-only families.',
            'Scores are not calibrated probabilities.', 'Do not compare with all-data scores as if their protocols were identical.']}
    dump(output / 'report.json', report)
    frozen = subprocess.check_output([sys.executable, '-m', 'pip', 'freeze'], text=True)
    (output / 'requirements-lock.txt').write_text(frozen, encoding='utf-8')
    dump(output / 'status.json', {'status': 'evaluation_complete'})
    print('Frozen threshold:', threshold)
    print('Test results:', json.dumps(result, indent=2))
    print('Results:', output)


if __name__ == '__main__':
    main()
