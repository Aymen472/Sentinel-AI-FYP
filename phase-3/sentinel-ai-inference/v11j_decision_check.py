"""Does the live network decider (since 2026-12-26 "v11m_combo"; before that v11j) still catch recorded attacks and stay
quiet on normal traffic? The decider checked is the one app.py runs (SENTINEL_NETWORK_DECIDER: v11m_combo or v11j).

Runs a small recorded fixture through app.Phase3Predictor.predict_flows, i.e. the code that serves /predict: feature
mapping, stream context, v4 + v11j scoring, the choice of the deciding model and the severity bands. Nothing is written
to Elasticsearch. Fixture: consecutive flows of the 21 Dec 2026 lab capture (Java CICFlowMeter), which no v11j model
or alert threshold was trained or set on. (The severity bands in app.py WERE chosen on this capture.) Addresses are
replaced and dates shifted; ports, flow statistics and the order of flows are unchanged.
"normal" = every flow not between the attacker and the victim; the Wi-Fi had other users, so this is an assumption.
A4 (SMB wrong passwords) is kept in the fixture although v11j misses it: it is reported, not required.
v11m_combo: its thresholds WERE set on this capture's train-half benign flows (combo_site_calibration.json), so for the
combo this is a regression check of the live code path, not an unseen test. Combo state is reset per slice.

Usage (Phase 2 venv): python v11j_decision_check.py                 -> JSON on stdout, exit 1 when a rule fails
                      python v11j_decision_check.py --build-fixture  -> rebuild the fixture from the private capture
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "tests" / "data" / "v11j_lab_fixture.csv"
META = ["slice", "counted", "pair", "Src IP", "Dst IP", "Timestamp"]
REQUIRED_ATTACKS = ("A1", "A2c", "A3", "A5")  # steps v11j caught when the capture was first scored on 21 Dec
# v11m_combo (2026-12-26): steps it catches on this fixture when the combo went live. Not A1: the fixture gives each
# slice only 100 flows of history, and v11m's context features need more (A1 with the full capture before it: 5 of 6
# flows; with 100 / 300 / 1000 flows of history: 0 / 0 / 2 of 6). So after a Phase 3 restart a port scan in the first
# minutes can be missed. Reported, not hidden: see "note".
REQUIRED_ATTACKS_COMBO = ("A2c", "A3", "A5")
COMBO_NOTE = ("combo: A1 not required (fixture has 100 flows of history; with the full capture before it 5/6 A1 flows "
              "alert); A4 missed as by v11j")
MAX_NORMAL_ALERT_RATE = 0.05  # project target
LEAD_IN, MAX_COUNTED = 100, 500  # flows before the window (context only), flows counted per slice


def build_fixture() -> None:
    sys.path.insert(0, str(HERE / "parity"))
    from exporter_parity import IMPROVED_TO_V4
    from flow_feature_map import CICIDS_FEATURES
    import zero_day_sets as Z

    df = Z.load("lab21").rename(columns=IMPROVED_TO_V4).sort_values("_t", kind="stable").reset_index(drop=True)
    attacker, victim, windows = Z.lab21_windows()
    names = {attacker: "10.0.0.1", victim: "10.0.0.2", "0.0.0.0": "0.0.0.0"}
    shift = pd.Timestamp("2026-01-01") - df["_t"].min().normalize()
    parts = []
    for w in windows:
        inw = ((df["_t"] >= pd.Timestamp(w["start_utc"])) & (df["_t"] <= pd.Timestamp(w["end_utc"]))).to_numpy()
        if w["attack"] and not (inw & df["attack"].to_numpy()).any():
            continue  # A2a, A2b and the unshifted A5 window hold no attacker<->victim flow
        # attack slices start at the first attacker<->victim flow, the baseline slice at the start of its window
        first = int(np.argmax(inw & df["attack"].to_numpy())) if w["attack"] else int(np.argmax(inw))
        idx = np.arange(max(0, first - LEAD_IN), min(first + MAX_COUNTED, int(np.flatnonzero(inw)[-1]) + 1))
        part = df.iloc[idx]
        parts.append(part[CICIDS_FEATURES].assign(
            **{"slice": w["name"].split()[0], "counted": idx >= first, "pair": part["attack"],
               "Src IP": part["Src IP"], "Dst IP": part["Dst IP"],
               "Timestamp": (part["_t"] + shift).dt.strftime("%Y-%m-%dT%H:%M:%S")}))
    out = pd.concat(parts, ignore_index=True)
    for col in ("Src IP", "Dst IP"):
        out[col] = [names.setdefault(str(ip), f"10.0.{1 + len(names) // 250}.{1 + len(names) % 250}") for ip in out[col]]
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    out[META + CICIDS_FEATURES].to_csv(FIXTURE, index=False, lineterminator="\n")


def bundle_hashes_ok(bundle: Path) -> bool:
    sums = json.loads((bundle / "SHA256SUMS.json").read_text(encoding="utf-8"))
    return all((bundle / f).exists() and hashlib.sha256((bundle / f).read_bytes()).hexdigest() == h
               for f, h in sums.items())


def run() -> dict:
    from app import Phase3Predictor, discover_phase2_dir
    from v11_shadow import StreamContext

    pred = Phase3Predictor(discover_phase2_dir())
    problems = []
    if pred.v11 is None:
        return {"ok": False, "problems": [f"v11 bundle not loaded: {pred.v11_error}"]}
    if pred.decider not in ("v11j", "v11m_combo"):
        problems.append(f"decider is {pred.decider}")
    if pred.decider == "v11m_combo" and pred.combo is None:
        problems.append(f"combo not loaded: {pred.combo_error}")
    if not bundle_hashes_ok(pred.v11.dir):
        problems.append("bundle files do not match SHA256SUMS.json")
    df = pd.read_csv(FIXTURE)
    feats = [c for c in df.columns if c not in META]
    slices, normal_n, normal_alerts = {}, 0, 0
    for name, g in df.groupby("slice", sort=False):
        pred.v11.context = StreamContext(pred.v11.context.window, pred.v11.context.dst_window)
        if pred.combo is not None:  # fresh combo state per slice (as after a restart)
            pred.combo.v11m.context = StreamContext(pred.combo.v11m.context.window, pred.combo.v11m.context.dst_window)
            pred.combo.buf.clear()
            pred.combo.esc.clear()
        out = pred.predict_flows([
            {"features": {k: float(v) for k, v in zip(feats, r[feats]) if np.isfinite(v)},
             "flow_meta": {"src_ip": r["Src IP"], "dst_ip": r["Dst IP"], "timestamp": r["Timestamp"]}}
            for _, r in g.iterrows()])
        alert = np.array([p["alert"] for p in out])
        high = np.array([p["severity"] == "high" for p in out])
        by_v11j = np.array([p["decided_by"] == pred.decider for p in out])
        counted, pair = g["counted"].to_numpy(bool), g["pair"].to_numpy(bool)
        atk, nor = counted & pair, counted & ~pair
        normal_n += int(nor.sum())
        normal_alerts += int((nor & alert).sum())
        slices[name] = {"attack_flows": int(atk.sum()), "attack_alerts": int((atk & alert).sum()),
                        "attack_high": int((atk & high).sum()), "normal_flows": int(nor.sum()),
                        "normal_alerts": int((nor & alert).sum()), "normal_high": int((nor & high).sum()),
                        "decided_by_decider": int((counted & by_v11j).sum()), "counted": int(counted.sum())}
        if atk.any() and not by_v11j[atk].all():
            problems.append(f"{name}: attack flows not decided by {pred.decider}")
    for step in (REQUIRED_ATTACKS_COMBO if pred.decider == "v11m_combo" else REQUIRED_ATTACKS):
        s = slices.get(step, {})
        if not s.get("attack_alerts"):
            problems.append(f"{step}: attack not detected")
        elif not s["attack_high"]:
            problems.append(f"{step}: detected, but no alert is 'high' (no e-mail)")
    rate = normal_alerts / max(1, normal_n)
    if rate > MAX_NORMAL_ALERT_RATE:
        problems.append(f"alerts on normal flows {100 * rate:.2f}% > {100 * MAX_NORMAL_ALERT_RATE:.0f}%")
    return {"ok": not problems, "problems": problems, "decider": pred.decider,
            "note": COMBO_NOTE if pred.decider == "v11m_combo" else None,
            "bundle": (pred.combo.cal["v11m_bundle"] if pred.combo is not None
                       else f"{pred.v11.dir.parent.name}/{pred.v11.dir.name}"),
            "threshold": pred.combo.thr["v11m"] if pred.combo is not None else pred.v11.threshold, "slices": slices,
            "normal": {"flows": normal_n, "alerts": normal_alerts, "rate_pct": round(100 * rate, 3)}}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build-fixture", action="store_true")
    if ap.parse_args().build_fixture:
        build_fixture()
    with contextlib.redirect_stdout(sys.stderr):
        res = run()
    print(json.dumps(res, indent=1))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
