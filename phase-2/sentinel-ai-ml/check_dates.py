"""Stream the combined CSV and count raw date/label pairs."""
import csv
import json
from collections import Counter
from pathlib import Path

root = Path(__file__).resolve().parent
source = root.parent / 'AI Sentinal' / 'data' / 'cleaned_combined.csv'
counts = Counter()
labels = Counter()
rows = 0
bad = 0
with source.open(encoding='utf-8-sig', errors='replace', newline='') as handle:
    reader = csv.reader(handle)
    header = [s.strip() for s in next(reader)]
    ti = header.index('Timestamp')
    li = header.index('Label')
    for row in reader:
        rows += 1
        if len(row) != len(header):
            bad += 1
            continue
        date = row[ti].strip().split(' ')[0]
        label = row[li].strip()
        counts[(date, label)] += 1
        labels[label] += 1
report = {'source': str(source), 'rows': rows, 'malformed_rows': bad,
          'labels': dict(labels), 'date_label_counts': [
              {'raw_date': d, 'label': l, 'count': n}
              for (d, l), n in sorted(counts.items())]}
target = root / 'combined_date_audit.json'
target.write_text(json.dumps(report, indent=2), encoding='utf-8')
print(json.dumps(report, indent=2))
