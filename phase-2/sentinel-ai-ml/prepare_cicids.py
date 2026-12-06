import argparse
from pathlib import Path

import pandas as pd


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--source",
        default="../AI Sentinal/data/cleaned_combined.csv"
    )
    parser.add_argument("--rows-per-class", type=int, default=20000)
    parser.add_argument("--chunksize", type=int, default=100000)
    args = parser.parse_args()

    source = Path(args.source)

    if not source.exists():
        raise FileNotFoundError(f"Source file not found: {source}")

    buffers = {}
    total_rows = 0

    for chunk in pd.read_csv(
        source,
        chunksize=args.chunksize,
        low_memory=False
    ):
        chunk.columns = chunk.columns.str.strip()
        chunk = chunk.drop_duplicates()

        chunk["Label"] = (
            chunk["Label"]
            .astype(str)
            .str.strip()
            .str.replace("\x96", "-", regex=False)
        )

        chunk = chunk.replace([float("inf"), float("-inf")], pd.NA)
        chunk = chunk.dropna()

        total_rows += len(chunk)

        for label, part in chunk.groupby("Label"):
            if label not in buffers:
                buffers[label] = part
            else:
                buffers[label] = pd.concat(
                    [buffers[label], part],
                    ignore_index=True
                )

            if len(buffers[label]) > args.rows_per_class:
                buffers[label] = buffers[label].sample(
                    n=args.rows_per_class,
                    random_state=42
                )

        print(f"Processed approximately {total_rows:,} rows")

    development = pd.concat(
        buffers.values(),
        ignore_index=True
    )

    development = development.drop_duplicates()
    development = development.sample(
        frac=1,
        random_state=42
    ).reset_index(drop=True)

    output = Path("data")
    output.mkdir(exist_ok=True)

    output_file = output / "cicids_dev.csv"
    development.to_csv(output_file, index=False)

    print()
    print("Development dataset created successfully")
    print("Rows:", len(development))
    print("Classes:")
    print(development["Label"].value_counts())
    print("Saved to:", output_file.resolve())


if __name__ == "__main__":
    main()