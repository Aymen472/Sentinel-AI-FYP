"""Run the frozen option1_train_eval external stage on a subset of the pre-registered captures, without editing the
frozen code (its SHA-256 stays equal to protocol.json). Used because DrDoS_SSDP was still downloading:
  main run      : --exclude drdos_ssdp          -> runs/option1_v1/results_external_<features>.json
  SSDP appendix : --only drdos_ssdp --appendix  -> runs/option1_v1/ssdp_appendix/results_external_<features>.json
The final model is deterministic (fixed seed, same training rows), so the appendix scores the same design.
"""
from __future__ import annotations

import argparse
import shutil
import sys

import option1_data as D
import option1_train_eval as T


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--exclude", nargs="*", default=[])
    ap.add_argument("--only", nargs="*", default=None)
    ap.add_argument("--appendix", action="store_true")
    ap.add_argument("--skip-v4", action="store_true")
    a = ap.parse_args()
    keep = {k: v for k, v in D.EXTERNAL.items() if k not in a.exclude and (a.only is None or k in a.only)}
    D.EXTERNAL.clear()
    D.EXTERNAL.update(keep)
    if a.appendix:
        sub = T.RUN / "ssdp_appendix"
        sub.mkdir(exist_ok=True)
        for n in ("protocol.json", "feature_selection.json"):
            shutil.copy2(T.RUN / n, sub / n)
        T.RUN = sub
    sys.argv = [sys.argv[0], "--stage", "external", "--features", a.features] + (["--skip-v4"] if a.skip_v4 else [])
    return T.main()


if __name__ == "__main__":
    sys.exit(main())
