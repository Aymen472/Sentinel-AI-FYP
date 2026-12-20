"""Why does v11 alert on ~89% of benign Java-CICFlowMeter Friday flows? Decompose flow features vs context features.
Benign Java flows paired with their twin in data/cicids2017_improved/friday.csv by Flow ID + start minute (unique keys).
4 inputs scored with bundle_all: csv_flow+csv_ctx, java_flow+csv_ctx, csv_flow+java_ctx, java_flow+java_ctx.
Read-only on every model. Output: parity/v11_friday_diag.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
ML = P3.parents[1] / "phase-2" / "sentinel-ai-ml"
JAVA_CSV = HERE / "java_cfm_out_friday_full" / "Friday-WorkingHours.merged_Flow.csv"
for p in (str(P3), str(HERE), str(ML)):
    if p not in sys.path:
        sys.path.insert(0, p)
_argv = sys.argv
sys.argv = [sys.argv[0], str(JAVA_CSV), str(HERE / "_unused.json")]
import java_cicflowmeter_parity_v2 as p2  # noqa: E402
sys.argv = _argv
from v11_shadow import V11Shadow  # noqa: E402
import generalisation_v6 as G  # noqa: E402
import generalisation_v7 as V7  # noqa: E402
import generalisation_v9 as V9  # noqa: E402
import train_cicids_lodo_v5_candidate as V5  # noqa: E402

N = 30_000


def ctx_of(df, ts_iso):
    src, dst = df["Src IP"].astype(str).to_numpy(), df["Dst IP"].astype(str).to_numpy()
    sp = pd.to_numeric(df["Source Port"], errors="coerce").fillna(0).to_numpy()
    dp = pd.to_numeric(df["Destination Port"], errors="coerce").fillna(0).to_numpy()
    return np.hstack([V7.context_features(src, dst, sp, dp, ts_iso), V9.dst_context(src, dst, dp, ts_iso)])


def main():
    cols = G.cicids_features()
    java = p2.load_java()
    jts = pd.to_datetime(java["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    jctx = ctx_of(java, jts.dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str))

    imp = pd.read_csv(ML / "data" / "cicids2017_improved" / "friday.csv", low_memory=False)
    imp.columns = imp.columns.str.strip()
    imp = imp.rename(columns=V5.IMPROVED_TO_V4)
    ictx = ctx_of(imp, imp["Timestamp"].astype(str))
    imp["_min"] = pd.to_datetime(imp["Timestamp"], errors="coerce").dt.floor("min")
    imp["_lab"] = imp["Label"].astype(str).str.strip().str.upper()

    def uniq_keys(df):
        k = pd.Series(list(zip(df["Flow ID"].astype(str), df["_min"])))
        return k, ~k.duplicated(keep=False).to_numpy()

    jk, ju = uniq_keys(java)
    ik, iu = uniq_keys(imp)
    ib = iu & (imp["_lab"] == "BENIGN").to_numpy()
    imap = {k: i for k, i in zip(ik[ib], np.flatnonzero(ib))}
    pairs = [(j, imap[k]) for j, k in zip(np.flatnonzero(ju), jk[ju]) if k in imap]
    rng = np.random.default_rng(7)
    pairs = [pairs[i] for i in np.sort(rng.choice(len(pairs), size=min(N, len(pairs)), replace=False))]
    J = np.array([p[0] for p in pairs])
    I = np.array([p[1] for p in pairs])
    jf = java.iloc[J][cols].apply(pd.to_numeric, errors="coerce").to_numpy("float64")
    if_ = imp.iloc[I][cols].apply(pd.to_numeric, errors="coerce").to_numpy("float64")
    ok = np.isfinite(jf).all(1) & np.isfinite(if_).all(1)
    jf, if_, jc, ic = jf[ok], if_[ok], jctx[J][ok], ictx[I][ok]

    sh = V11Shadow(ML / "runs" / "cicids_v11_live" / "bundle_all")
    thr = sh.cfg["thresholds"]
    out = {"pairs": int(len(jf)), "bundle": "bundle_all", "thresholds": thr, "fpr": {}}
    for name, M in (("csv_flow+csv_ctx", np.hstack([if_, ic])), ("java_flow+csv_ctx", np.hstack([jf, ic])),
                    ("csv_flow+java_ctx", np.hstack([if_, jc])), ("java_flow+java_ctx", np.hstack([jf, jc]))):
        s = sh.score_matrix(M)
        out["fpr"][name] = {op: float((s["score"] >= t).mean()) for op, t in thr.items()}
        out["fpr"][name]["A_only_op1_share_ge_thr"] = float((s["A"] >= thr["op1"]).mean())
        out["fpr"][name]["B_only_op1_share_ge_thr"] = float((s["B"] >= thr["op1"]).mean())
        print(name, out["fpr"][name])

    agree = {}
    for k, c in enumerate(cols):
        a, b = jf[:, k], if_[:, k]
        agree[c] = float((np.abs(a - b) <= np.maximum(0.01 * np.abs(b), 1e-6)).mean())
    ctx_names = sh.ctx_names
    for k, c in enumerate(ctx_names):
        a, b = jc[:, k], ic[:, k]
        agree["ctx:" + c] = float((np.abs(a - b) <= np.maximum(0.01 * np.abs(b), 1e-6)).mean())
    out["agreement_within_1pct"] = dict(sorted(agree.items(), key=lambda kv: kv[1]))
    pa = sh.parts["A"]

    def z(X):
        return np.clip((np.sign(X) * np.log1p(np.abs(X)) - pa.med) / pa.iqr, -100, 100)
    zA_j, zA_i = z(np.hstack([jf, jc[:, :6]])), z(np.hstack([if_, ic[:, :6]]))  # part A = 72 flow + 6 v7 ctx
    shift = np.median(np.abs(zA_j - zA_i), axis=0)
    names = pa.features
    out["largest_median_abs_shift_normalised_A"] = {names[i]: float(shift[i]) for i in np.argsort(-shift)[:15]}
    out["examples_first5"] = {names[i]: {"java": jf[:5, i].tolist() if i < 72 else jc[:5, i - 72].tolist(),
                                         "csv": if_[:5, i].tolist() if i < 72 else ic[:5, i - 72].tolist()}
                              for i in np.argsort(-shift)[:8]}
    (HERE / "v11_friday_diag.json").write_text(json.dumps(out, indent=2, default=float), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("pairs", "fpr", "largest_median_abs_shift_normalised_A")}, indent=1))


if __name__ == "__main__":
    main()
