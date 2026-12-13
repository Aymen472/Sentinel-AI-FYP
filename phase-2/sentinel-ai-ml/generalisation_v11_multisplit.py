"""Phase 2 v11 (RESEARCH ONLY - nothing deployed; frozen v4 / UNSW v3 / Phase 4 models untouched).

Multi-split repeat of the v10 study. v10 reported one split (salt "cicids-v9"); its own verdict says the smaller
families (Patator, Botnet, Infiltration) move by several points between splits. v11 repeats the IDENTICAL v10 fold
code (generalisation_v10.run_fold: same features, models, caps, seed, fusions, FPR budgets, multi-source re-scoring)
on 5 row splits and reports mean +/- sample std and min-max per family:
  split_0  salt "cicids-v9"   = the published v10 split (re-run, not copied, so it doubles as a reproducibility check)
  split_1..split_4  salts "cicids-v11-s1".."cicids-v11-s4" (new, chosen before any result was seen)
The split is a hash of the de-duplicated feature vector into 10 buckets (train 0-5, val 6-7, test 8-9), so a
different salt moves every row to a different partition. Resumable: each (split, fold) is saved as it finishes.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

import generalisation_v6 as G
import generalisation_v7 as V7
import generalisation_v9 as V9
import generalisation_v10 as V10

ROOT = G.ROOT
RUN = Path(os.environ.get("GEN_V11_RUN", ROOT / "runs" / "generalisation_v11_multisplit"))
G.RUN = V7.RUN = V9.RUN = V10.RUN = RUN
SPLITS = {"split_0": "cicids-v9", "split_1": "cicids-v11-s1", "split_2": "cicids-v11-s2",
          "split_3": "cicids-v11-s3", "split_4": "cicids-v11-s4"}
log = logging.getLogger("gen_v11")


def cmd_protocol(args):
    p = RUN / "protocol.json"
    if p.exists():
        raise SystemExit("protocol.json already frozen")
    G.dump(p, {"frozen_at_utc": datetime.now(timezone.utc).isoformat(),
               "status": "RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched",
               "purpose": "measure split-to-split variance of the v10 result (v10 verdict: single split only)",
               "fold_code": "generalisation_v10.run_fold, unchanged", "split_salts": SPLITS,
               "split_buckets": G.SPLIT, "caps": G.CAPS["cicids"], "seed": G.SEED,
               "fusions": V10.FUSIONS, "fpr_budgets": V10.FPRS, "multisource": "K in " + str(V9.SOURCES_K),
               "statistics": "per family: mean, sample std (ddof=1), min, max over the 5 splits; pooled recall per split",
               "hybrid_weights": G.WEIGHTS["cicids"], "frozen_model_sha256": G.frozen_hashes()})
    log.info("v11 protocol frozen")


def cmd_run(args):
    X, lab, fam, vec, alt, names, info = V9.load_v9("c")
    assert names[73] == "ctx_dst" and names[75] == "ctx_dst_sport" and names[78] == "dctx_n", names[72:]
    counts = {k: int(v) for k, v in pd.Series(fam).value_counts().items()}
    log.info("v11: %d rows, families %s", len(fam), counts)
    out = RUN / "multisplit_results.json"
    part = out.with_suffix(".partial.json")
    done = json.loads(part.read_text(encoding="utf-8")) if part.exists() else {}
    for sname, salt in SPLITS.items():
        buckets = G.bucket(vec, salt)
        folds = done.setdefault(sname, {})
        for held in [f for f in counts if f != "Normal"]:  # leave-one-family-out folds only (as in the v10 tables)
            fname = f"heldout_{held}"
            if fname in folds:
                continue
            log.info("v11 %s (salt %s): %s", sname, salt, fname)
            folds[fname] = V10.run_fold(f"{sname}/{fname}", X, fam, lab, buckets, held, alt)
            G.dump(part, done)
    G.dump(out, {"rows": int(len(fam)), "family_counts": counts, "dedup": info, "split_salts": SPLITS,
                 "features_A": [names[i] for i in V10.COLS_A], "features_B": [names[i] for i in V10.COLS_B],
                 "splits": done, "complete": True})
    G.check_frozen_unchanged()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "run"])
    args = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if args.command == "protocol":
        return cmd_protocol(args)
    if not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    cmd_run(args)


if __name__ == "__main__":
    main()
