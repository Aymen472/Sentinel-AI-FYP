"""Phase 3 throughput: how many flows per second can the live scoring path handle on this PC?

Starts its OWN copy of the inference API (port 18000) and flow receiver (18001), so running services are not
touched. Models are only read. Rows come from data/cicids_dev.csv (half BENIGN, half attack). Every stage runs for a
fixed time after a warm-up and counts completed requests.

Stages
  api_*            POST /predict directly
  api_4_clients_while_explaining   the same while one background client keeps asking /explain (alert flood)
  receiver_*       POST /flow with the receiver in --dry-run (everything except the Elasticsearch write)
  receiver_flows_* POST /flows, 100 flows per request (only if the receiver has that endpoint)
  receiver_es_*    optional (--es-flows N): N BENIGN flows really indexed in sentinel-ml-alerts, test_run=true
  vectorised_*     the frozen models scoring a whole table at once. NOT how the live path works today; it shows
                   what batching could gain.

Run (Phase 2 team venv): python throughput_test.py --seconds 8 --es-flows 60
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import requests

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from flow_feature_map import CICIDS_FEATURES  # noqa: E402
from replay_e2e_test import wait_for_health  # noqa: E402

API, RECV = "http://127.0.0.1:18000", "http://127.0.0.1:18001"


def load_flows(p2: Path, n: int):
    df = pd.read_csv(p2 / "data" / "cicids_dev.csv", low_memory=False)
    ben, att = df[df["Label"] == "BENIGN"], df[df["Label"] != "BENIGN"]
    df = pd.concat([ben.sample(n // 2, random_state=7), att.sample(n - n // 2, random_state=7)]).sample(frac=1, random_state=7)
    x = df[CICIDS_FEATURES].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return x.astype(float).to_dict("records"), df["Label"].tolist()


def drive(url: str, bodies, clients: int, seconds: float = 0.0, total: int = 0):
    """Closed-loop load: each client sends its next request as soon as the previous one is answered."""
    lock, nxt, lat, errors = threading.Lock(), [0], [], [0]
    stop_at = time.perf_counter() + seconds if seconds else None

    def worker():
        s = requests.Session()
        while True:
            with lock:
                i = nxt[0]
                if (total and i >= total) or (stop_at and time.perf_counter() >= stop_at):
                    return
                nxt[0] += 1
            t = time.perf_counter()
            try:
                ok = s.post(url, json=bodies[i % len(bodies)], timeout=60).status_code == 200
            except requests.RequestException:
                ok = False
            with lock:
                if ok:
                    lat.append(time.perf_counter() - t)
                else:
                    errors[0] += 1

    t0 = time.perf_counter()
    ts = [threading.Thread(target=worker) for _ in range(clients)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    wall = time.perf_counter() - t0
    ms = np.array(lat) * 1000 if lat else np.array([np.nan])
    return {"clients": clients, "flows": len(lat), "errors": errors[0], "wall_s": round(wall, 2),
            "flows_per_s": round(len(lat) / wall, 2), "latency_median_ms": round(float(np.median(ms)), 1),
            "latency_p95_ms": round(float(np.percentile(ms, 95)), 1)}


def per_flow(result, size):
    """Request counts -> flow counts for stages that send `size` flows per request (latency stays per request)."""
    return dict(result, flows=result["flows"] * size, flows_per_s=round(result["flows"] * size / result["wall_s"], 2),
                flows_per_request=size)


def machine():
    out = {"cpu": platform.processor(), "logical_cpus": os.cpu_count()}
    try:
        import psutil
        out.update(cpu_percent=psutil.cpu_percent(1.0), free_ram_mb=int(psutil.virtual_memory().available / 2**20))
    except ImportError:
        ps = ("$o=Get-CimInstance Win32_OperatingSystem;$c=Get-CimInstance Win32_Processor;"
              "\"$($c.Name)|$($c.LoadPercentage)|$([int]($o.FreePhysicalMemory/1024))\"")
        name, load, free = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True,
                                          text=True).stdout.strip().split("|")
        out.update(cpu=name.strip(), cpu_percent=float(load or 0), free_ram_mb=int(free))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=8)
    ap.add_argument("--es-flows", type=int, default=0)
    ap.add_argument("--skip-vectorised", action="store_true")
    ap.add_argument("--clients", default="1,4,32", help="client counts for the api stages")
    ap.add_argument("--code-dir", type=Path, default=HERE, help="folder with another app.py/live_flow_receiver.py to compare")
    ap.add_argument("--tag", default="", help="added to the report file name")
    args = ap.parse_args()
    p2 = ROOT / "phase-2" / "sentinel-ai-ml"
    flows, labels = load_flows(p2, 400)
    bodies = [{"features": f} for f in flows]
    attacks = [b for b, l in zip(bodies, labels) if l != "BENIGN"]
    has_bulk = "/flows" in (args.code_dir / "live_flow_receiver.py").read_text(encoding="utf-8")
    chunks = [{"flows": bodies[i:i + 100]} for i in range(0, len(bodies), 100)]
    rep = {"tag": args.tag, "generated_utc": datetime.now(timezone.utc).isoformat(), "seconds_per_stage": args.seconds,
           "machine_before": machine(), "stages": {}}
    st = rep["stages"]
    env = dict(os.environ, PHASE2_ML_DIR=str(p2), PORT="18000", HOST="127.0.0.1")
    quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs = []

    def receiver(*extra):
        p = subprocess.Popen([sys.executable, str(args.code_dir / "live_flow_receiver.py"), "--port", "18001", "--api-url", API,
                              "--phase1-dir", str(ROOT / "phase-1" / "Sentinel AI"),
                              *extra], env=env, **quiet)
        procs.append(p)
        wait_for_health(RECV, 30)
        return p

    try:
        procs.append(subprocess.Popen([sys.executable, str(args.code_dir / "app.py")], env=env, **quiet))
        rep["api_health"] = {k: v for k, v in wait_for_health(API, 120).items() if k != "phase2_dir"}
        drive(API + "/predict", bodies, 1, total=15)  # warm-up, not counted
        for c in map(int, args.clients.split(",")):
            st[f"api_{c}_clients"] = drive(API + "/predict", bodies, c, args.seconds)
        done, n_expl = threading.Event(), [0]

        def explain():
            while not done.is_set():
                r = requests.post(API + "/explain", json=attacks[n_expl[0] % len(attacks)], timeout=120)
                n_expl[0] += r.status_code == 200
        t = threading.Thread(target=explain)
        t.start()
        st["api_4_clients_while_explaining"] = drive(API + "/predict", bodies, 4, args.seconds)
        done.set()
        t.join()
        st["api_4_clients_while_explaining"]["explanations_completed"] = n_expl[0]
        r = receiver("--dry-run")
        for c in (1, 4):
            st[f"receiver_{c}_clients"] = drive(RECV + "/flow", bodies, c, args.seconds)
        if has_bulk:
            st["receiver_flows_100_per_request"] = per_flow(drive(RECV + "/flows", chunks, 1, args.seconds), 100)
        r.terminate(); r.wait(10)
        if args.es_flows:
            batch = "throughput-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            benign = [dict(b, test_run=True, test_batch_id=batch, ground_truth_label="BENIGN",
                           dataset="cicids2017_phase3_replay", capture_file="throughput_test",
                           flow_id=f"{batch}-{i:04d}")
                      for i, b in enumerate(b for b, l in zip(bodies, labels) if l == "BENIGN")]
            receiver()
            st["receiver_es_4_clients"] = drive(RECV + "/flow", benign, 4, total=min(args.es_flows, len(benign)))
            if has_bulk:
                bulk = [{"flows": benign[i:i + 100]} for i in range(0, 200, 100)]
                st["receiver_es_flows_100_per_request"] = per_flow(drive(RECV + "/flows", bulk, 1, total=2), 100)
            rep["receiver_health_after_es"] = requests.get(RECV + "/health", timeout=10).json()
            st["receiver_es_4_clients"].update(test_batch_id=batch, note="rows labelled BENIGN; the few the model flags anyway are counted in receiver_health_after_es")
        rep["machine_after_live_stages"] = machine()
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                p.wait(10)

    if not args.skip_vectorised:  # after the API is stopped, so only one copy of the models is in memory
        sys.path.insert(0, str(p2))
        from hybrid_engine import CICIDSHybridEngine
        eng = CICIDSHybridEngine(run_dir=p2 / "runs" / "cicids_hybrid_v4")
        one = np.array([eng.predict_one(f)["attack_score"] for f in flows[:30]])
        for n in (100, 1000, 10000):
            x = pd.DataFrame([flows[i % len(flows)] for i in range(n)])[eng.features]
            ts = []
            for _ in range(3):
                t0 = time.perf_counter()
                s = (eng.weights["random_forest"] * eng.rf.predict_proba(x)[:, 1]
                     + eng.weights["xgboost"] * eng.xgb.predict_proba(x)[:, 1]
                     + eng.weights["dnn"] * eng.dnn.predict(eng.scaler.transform(x).astype("float32"),
                                                            batch_size=1024, verbose=0)[:, 0])
                ts.append(time.perf_counter() - t0)
            st[f"vectorised_{n}_rows"] = {"flows_per_s": round(n / float(np.median(ts)), 1),
                                          "median_s": round(float(np.median(ts)), 3),
                                          "max_score_diff_vs_live_path": float(np.abs(s[:30] - one).max())}
    out = ROOT / "phase-7" / "reports" / f"throughput_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}{'_' + args.tag if args.tag else ''}.json"
    out.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(out.name)
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
