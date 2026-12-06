"""Bounded CSV inspection using Python's standard library."""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def inspect(path, limit):
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        columns = [c.strip() for c in next(reader)]
        target = next((i for i, c in enumerate(columns) if c in ("Label", "attack_cat")), None)
        counts = Counter()
        malformed = 0
        sampled = 0
        for row in reader:
            sampled += 1
            if len(row) != len(columns):
                malformed += 1
            elif target is not None:
                counts[row[target].strip()] += 1
            if sampled >= limit:
                break
    return {"file": path.name, "bytes": path.stat().st_size, "columns": columns,
            "duplicate_column_names": [k for k, v in Counter(columns).items() if v > 1],
            "sample_rows": sampled, "sample_malformed_rows": malformed,
            "sample_labels": dict(counts)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, default=Path(__file__).resolve().parent.parent / "AI Sentinal" / "data")
    parser.add_argument("--sample-rows", type=int, default=1000)
    args = parser.parse_args()
    if not args.data_dir.is_dir() or args.sample_rows < 1:
        parser.error("Provide an existing directory and positive sample size")
    files = sorted(args.data_dir.glob("*.csv"))
    if not files:
        parser.error("No CSV files found")
    report = {"note": "First rows only; counts are not representative of the full dataset.",
              "data_directory": str(args.data_dir.resolve()),
              "wednesday_raw_file_present": any("Wednesday" in p.name for p in files),
              "files": [inspect(p, args.sample_rows) for p in files]}
    destination = Path(__file__).resolve().parent / "dataset_inventory.json"
    destination.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("Inspected", len(files), "CSV files. Report:", destination)


if __name__ == "__main__":
    main()
