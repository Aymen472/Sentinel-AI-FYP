"""Read-only source audit; disk-backed hashes keep memory bounded."""
import csv
import hashlib
import json
import math
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path

root = Path(__file__).resolve().parent
source = root.parent / 'AI Sentinal' / 'data' / 'cleaned_combined.csv'


def digest(values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=True, separators=(',', ':')).encode()).digest()


def main():
    counts = Counter()
    missing = Counter()
    invalid = Counter()
    nonfinite = Counter()
    labels = Counter()
    with tempfile.TemporaryDirectory(prefix='audit-', dir=root) as tmp:
        db = sqlite3.connect(str(Path(tmp) / 'hashes.sqlite'))
        try:
            db.execute('PRAGMA cache_size=-16384')
            db.execute('CREATE TABLE rows (h BLOB PRIMARY KEY) WITHOUT ROWID')
            db.execute('CREATE TABLE features (h BLOB, label TEXT, n INTEGER, PRIMARY KEY(h,label)) WITHOUT ROWID')
            with source.open(encoding='utf-8-sig', errors='strict', newline='') as handle:
                reader = csv.reader(handle)
                header = [c.strip() for c in next(reader)]
                label_index = header.index('Label')
                excluded = {'Flow ID', 'Source IP', 'Destination IP', 'Timestamp', 'Label', 'Fwd Header Length.1'}
                numeric = [i for i, c in enumerate(header) if c not in {'Flow ID','Source IP','Destination IP','Timestamp','Label'}]
                features = [i for i, c in enumerate(header) if c not in excluded]
                a, b = header.index('Fwd Header Length'), header.index('Fwd Header Length.1')
                for row in reader:
                    counts['rows'] += 1
                    if len(row) != len(header):
                        counts['wrong_width'] += 1
                        continue
                    row = [v.strip() for v in row]
                    labels[row[label_index]] += 1
                    for i, value in enumerate(row):
                        if value.lower() in {'', 'nan', 'null', 'none', 'na', 'n/a'}:
                            missing[header[i]] += 1
                    normalized = {}
                    for i in numeric:
                        try:
                            number = float(row[i])
                            if not math.isfinite(number):
                                nonfinite[header[i]] += 1
                            normalized[i] = format(0.0 if number == 0 else number, '.17g')
                        except ValueError:
                            invalid[header[i]] += 1
                            normalized[i] = row[i]
                    if normalized[a] != normalized[b]:
                        counts['header_length_mismatches'] += 1
                    result = db.execute('INSERT OR IGNORE INTO rows VALUES (?)', (digest(row),))
                    if result.rowcount == 0:
                        counts['duplicate_full_rows'] += 1
                    key = digest([normalized[i] for i in features])
                    db.execute('INSERT INTO features VALUES (?,?,1) ON CONFLICT(h,label) DO UPDATE SET n=n+1', (key, row[label_index]))
                    if counts['rows'] % 100000 == 0:
                        db.commit()
                        print('Audited', counts['rows'], 'rows', flush=True)
            db.commit()
            unique_features = db.execute('SELECT COUNT(*) FROM (SELECT h FROM features GROUP BY h)').fetchone()[0]
            conflicting = db.execute('SELECT COUNT(*) FROM (SELECT h FROM features GROUP BY h HAVING COUNT(*)>1)').fetchone()[0]
            report = {'source': str(source), 'counts': dict(counts), 'labels': dict(labels),
                      'missing_by_column': dict(missing), 'invalid_numeric_by_column': dict(invalid),
                      'nonfinite_by_column': dict(nonfinite), 'candidate_features': [header[i] for i in features],
                      'unique_feature_vectors': unique_features,
                      'repeated_feature_rows': counts['rows'] - counts['wrong_width'] - unique_features,
                      'feature_vectors_with_conflicting_labels': conflicting,
                      'method': 'SHA256 hashes; full-row hashes use stripped strings. Feature hashes use normalized numeric values with identifiers, timestamp, label and repeated header column excluded. Duplicate matches are candidate split-leakage risks, not proof of leakage in earlier models. No source changes.'}
            output = root / 'full_data_audit.json'
            output.write_text(json.dumps(report, indent=2), encoding='utf-8')
            print(json.dumps(report, indent=2), flush=True)
        finally:
            db.close()


if __name__ == '__main__':
    main()
