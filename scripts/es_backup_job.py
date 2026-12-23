"""Scheduled Elasticsearch backup, pre-restore integrity gate and restore drill for Sentinel-AI.

  python scripts/es_backup_job.py backup   # daily: snapshot -> SHA-256 manifest -> off-host copy -> verify copy
  python scripts/es_backup_job.py backup --if-due  # scheduled hourly: does nothing if today's backup already succeeded
  python scripts/es_backup_job.py drill    # weekly: integrity gate -> restore ALL sentinel-* under new names -> compare -> clean up
  python scripts/es_backup_job.py verify   # integrity gate only (run this before any real restore)

Safety: live indices are never restored over, closed or deleted. The drill deletes only the renamed copies it created
itself in the same run. The off-host copy is additive (nothing is deleted there). TLS is always verified.
Evidence (no secrets, no user paths) goes to phase-5/docs/evidence/; exit code 0 = every check passed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

ROOT = Path(__file__).resolve().parents[1]
P1 = ROOT / "phase-1" / "Sentinel AI"
CA = str(P1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem")
REPO_DIR = P1 / "es-snapshots"
REPO, REPO_PATH = "sentinel_fs", "/usr/share/elasticsearch/snapshots"
ES = "https://127.0.0.1:9200"
EVIDENCE = ROOT / "phase-5" / "docs" / "evidence"
BACKUP_EVIDENCE = EVIDENCE / "backup_status.json"
DRILL_EVIDENCE = EVIDENCE / "restore_drill.json"
MANIFEST = ROOT / "phase-1" / "Sentinel AI" / "es-snapshots-manifest.json"  # local only (git-ignored)
LOG = ROOT / "phase-5" / "logs" / "es_backup_job.log"
DRILL_PREFIX = "drillcopy-"
DRILL_BATCH = 20
SLOW = "master_timeout=10m"
READY_WAIT_S = 600  # after a Docker start the shards need a few minutes to recover
BACKUP_HOUR = 13  # local time of the daily backup, as in register_backup_tasks.ps1
MIN_FREE_GB = 3.0  # never fill the system drive with the OneDrive copy
# Frozen models pinned in phase-7/config/expected_hashes.json are copied too (read-only; originals are never changed).
PINNED = ROOT / "phase-7" / "config" / "expected_hashes.json"
TASKS = ("Sentinel-AI Daily Backup", "Sentinel-AI Weekly Restore Drill")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def log(msg: str) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{now()} {msg}\n")
    if sys.stdout:
        print(msg, flush=True)


# ---------- pure helpers (unit-tested) ----------

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_tree(root: Path, rels: Optional[List[str]] = None) -> Dict[str, str]:
    """rel path -> sha256. A listed file that does not exist is left out (the caller reports it missing)."""
    if rels is None:
        rels = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
    present = [r for r in rels if (root / r).is_file()]
    with ThreadPoolExecutor(max_workers=4) as ex:
        return dict(zip(present, ex.map(lambda r: sha256(root / r), present)))


def compare(expected: Dict[str, str], actual: Dict[str, str]) -> Dict[str, Any]:
    missing = sorted(set(expected) - set(actual))
    changed = sorted(k for k in expected if k in actual and expected[k] != actual[k])
    return {"expected_files": len(expected), "matched": len(expected) - len(missing) - len(changed),
            "missing": missing[:20], "missing_count": len(missing), "changed": changed[:20],
            "changed_count": len(changed), "ok": bool(expected) and not missing and not changed}


def count_ok(before: int, after: int, restored: int) -> bool:
    """A live index can grow while the snapshot runs, so the restored count must lie between the two live counts."""
    return min(before, after) <= restored <= max(before, after)


def backup_due(history: List[Dict[str, Any]], at: datetime) -> bool:
    """True unless a verified backup was made since the latest 13:00 (local time of `at`)."""
    slot = at.replace(hour=BACKUP_HOUR, minute=0, second=0, microsecond=0)
    if slot > at:
        slot -= timedelta(days=1)
    return not any(h.get("ok") is True and datetime.fromisoformat(h["utc"]) >= slot for h in history)


def write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def pinned_models(doc: Any) -> Dict[str, str]:
    """Collect {relative path: sha256} from the pinned-hash file, whatever its nesting."""
    out: Dict[str, str] = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            if isinstance(v, str) and len(v) == 64 and "/" in k:
                out[k] = v.lower()
            else:
                out.update(pinned_models(v))
    return out


# ---------- Elasticsearch ----------

def env_password() -> str:
    for line in (P1 / ".env").read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("ELASTIC_PASSWORD="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError("ELASTIC_PASSWORD not found")


_session = requests.Session()


def call(method: str, path: str, timeout: int = 60, **kw: Any) -> Any:
    if not _session.auth:
        _session.auth, _session.verify = ("elastic", env_password()), CA
    r = _session.request(method, f"{ES}/{path}", timeout=timeout, **kw)
    if r.status_code >= 400:
        raise RuntimeError(f"{method} {path.split('?')[0]} -> HTTP {r.status_code}: {r.text[:300]}")
    return r.json() if r.content else {}


def wait_ready(limit_s: float = READY_WAIT_S, pause_s: float = 15) -> None:
    """Wait for Elasticsearch to answer with all primary shards assigned; a snapshot before that would be partial."""
    end = time.monotonic() + limit_s
    while True:
        try:
            state = "cluster status " + call("GET", "_cluster/health", timeout=20)["status"]
            if not state.endswith("red"):
                return
        except (requests.RequestException, RuntimeError) as exc:
            state = type(exc).__name__
        if time.monotonic() >= end:
            raise RuntimeError(f"Elasticsearch not ready after {limit_s:.0f} s ({state}); is Docker Desktop running?")
        time.sleep(pause_s)


def counts(pattern: str) -> Dict[str, int]:
    """Exact per-index document counts (refreshes first so the numbers are current)."""
    call("POST", f"{pattern}/_refresh")
    return {r["index"]: int(r["docs.count"] or 0)
            for r in call("GET", f"_cat/indices/{pattern}?format=json&h=index,docs.count&expand_wildcards=open")}


def scheduled_tasks() -> Dict[str, bool]:
    out = {}
    for t in TASKS:
        p = subprocess.run(["schtasks", "/Query", "/TN", t], capture_output=True, creationflags=0x08000000)
        out[t] = p.returncode == 0
    return out


def onedrive_in_sync(folder: Path) -> Optional[Dict[str, int]]:
    """Ask Windows for the cloud state of the top-level repository items (2 = in sync)."""
    ps = ("$n=(New-Object -ComObject Shell.Application).NameSpace($env:SENTINEL_DST);$a=0;$b=0;"
          "foreach($i in @($n.Items())){$a++;if($i.ExtendedProperty('System.StorageProviderState') -eq 2){$b++}};\"$a $b\"")
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,
                           env={**os.environ, "SENTINEL_DST": str(folder)}, creationflags=0x08000000)
        a, b = p.stdout.split()
        return {"top_level_items": int(a), "reported_in_sync": int(b)}
    except Exception:
        return None


# ---------- jobs ----------

def integrity_gate() -> Dict[str, Any]:
    """RC.RP-03: prove the backup is intact BEFORE a restore (SHA-256 manifest + Elasticsearch's own checksums)."""
    if not MANIFEST.is_file():
        return {"ok": False, "reason": "no manifest; run the backup job first"}
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    files = compare(man["files"], hash_tree(REPO_DIR, list(man["files"])))
    r = call("POST", f"_snapshot/{REPO}/_verify_integrity", timeout=600)
    res = r.get("results", {})
    es_ok = res.get("result") == "pass" and int(res.get("total_anomalies", 1)) == 0
    return {"checked_utc": now(), "ok": files["ok"] and es_ok, "manifest_created_utc": man["created_utc"],
            "snapshot": man["snapshot"], "sha256_check": files,
            "elasticsearch_verify_integrity": {"result": res.get("result"), "total_anomalies": res.get("total_anomalies")}}


def copy_models(dst: Path) -> Dict[str, Any]:
    """Copy the pinned frozen models off-host and check source and copy against the pinned hashes."""
    pinned = pinned_models(json.loads(PINNED.read_text(encoding="utf-8")))
    src = compare(pinned, hash_tree(ROOT, list(pinned)))
    if src["ok"]:
        for rel in pinned:
            d = dst / rel
            if not d.is_file() or sha256(d) != pinned[rel]:
                d.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, d)
    return {"source_matches_pinned_hashes": src["ok"], "copy_check": compare(pinned, hash_tree(dst, list(pinned)))}


def backup() -> bool:
    started = time.time()
    call("PUT", f"_snapshot/{REPO}", json={"type": "fs", "settings": {"location": REPO_PATH, "compress": True}})
    name = "sentinel-" + datetime.now(timezone.utc).strftime("%Y%m%dt%H%M%Sz")
    before = counts("sentinel-*")
    call("PUT", f"_snapshot/{REPO}/{name}?wait_for_completion=true", timeout=900,
         json={"indices": "sentinel-*", "include_global_state": False, "metadata": {"taken_by": "scripts/es_backup_job.py"}})
    after = counts("sentinel-*")
    info = call("GET", f"_snapshot/{REPO}/{name}")["snapshots"][0]
    snap_ok = info["state"] == "SUCCESS" and info["shards"]["failed"] == 0

    files = hash_tree(REPO_DIR)
    write_json(MANIFEST, {"created_utc": now(), "snapshot": name, "files": files,
                          "counts": {i: [before.get(i, 0), after.get(i, before.get(i, 0))] for i in info["indices"]}})

    offhost: Dict[str, Any] = {"kind": "onedrive", "verified": False}
    od = os.environ.get("OneDrive")
    if od and Path(od).is_dir():
        dst = Path(od) / "Sentinel-AI-Backups" / "es-snapshots"
        free_gb = shutil.disk_usage(od).free / 1e9
        need_gb = sum((REPO_DIR / r).stat().st_size for r in files if not (dst / r).is_file()) / 1e9
        if free_gb - need_gb < MIN_FREE_GB:
            raise RuntimeError(f"off-host copy skipped: only {free_gb:.1f} GB free on the OneDrive drive")
        state_before = onedrive_in_sync(dst) if dst.is_dir() else None
        new = 0
        for rel in files:
            s, d = REPO_DIR / rel, dst / rel
            # Repository blobs are write-once; only root files (index.latest) are rewritten, and those are always copied.
            if not d.is_file() or d.stat().st_size != s.stat().st_size or "/" not in rel:
                d.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(s, d)
                new += 1
        cmp_ = compare(files, hash_tree(dst, list(files)))
        shutil.copy2(MANIFEST, dst.parent / "es-snapshots-manifest.json")
        models = copy_models(dst.parent / "models")
        offhost.update({"verified": cmp_["ok"] and models["copy_check"]["ok"], "frozen_models": models, "files_copied_this_run": new, "sha256_check": cmp_,
                        "cloud_state_of_previous_copy": state_before,
                        "cloud_state_right_after_copy": onedrive_in_sync(dst)})
    else:
        offhost["reason"] = "OneDrive folder not found"

    ok = snap_ok and offhost["verified"]
    prev = json.loads(BACKUP_EVIDENCE.read_text(encoding="utf-8")) if BACKUP_EVIDENCE.is_file() else {}
    history = (prev.get("history") or [])[-29:] + [{"utc": now(), "snapshot": name, "ok": ok}]
    write_json(BACKUP_EVIDENCE, {
        "controls": ["PR.DS-11", "A.8.13"], "generated_utc": now(), "ok": ok, "snapshot": name,
        "snapshot_state": info["state"], "indices": len(info["indices"]), "shards": info["shards"],
        "documents": sum(after.get(i, 0) for i in info["indices"]),
        "repository_bytes": sum((REPO_DIR / r).stat().st_size for r in files),
        "offhost_copy": offhost, "scheduled_tasks_registered": scheduled_tasks(),
        "seconds": round(time.time() - started, 1),
        "scope": "Elasticsearch sentinel-* indices and the frozen Phase 2/4 models with pinned hashes. Code and configuration are in "
                 "Git. The off-host copy has no extra encryption of its own (OneDrive account protection only).",
        "history": history})
    log(f"backup {name} ok={ok} indices={len(info['indices'])} offhost={offhost['verified']}")
    return ok


def drill() -> bool:
    started = time.time()
    gate = integrity_gate()
    rep: Dict[str, Any] = {"controls": ["RC.RP-05", "RC.RP-03"], "generated_utc": now(), "ok": False,
                           "integrity_gate_before_restore": gate, "restore_started": False}
    if gate["ok"]:
        man = json.loads(MANIFEST.read_text(encoding="utf-8"))
        names = sorted(man["counts"])
        prefix = DRILL_PREFIX + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S") + "-"
        if counts(prefix + "*"):
            raise RuntimeError("drill target names already exist; refusing to continue")
        rep["restore_started"] = True
        bad: List[str] = []
        restored = docs = failed_shards = 0
        restore_s = 0.0
        # Small batches, each cleaned up before the next one: one big restore overloaded this single 2 GB-heap node.
        for i in range(0, len(names), DRILL_BATCH):
            batch = names[i:i + DRILL_BATCH]
            try:
                t0 = time.time()
                res = call("POST", f"_snapshot/{REPO}/{man['snapshot']}/_restore?wait_for_completion=true&{SLOW}", timeout=900, json={
                    "indices": ",".join(batch), "include_global_state": False, "include_aliases": False,
                    "rename_pattern": "(.+)", "rename_replacement": prefix + "$1",
                    "index_settings": {"index.number_of_replicas": 0},
                    "ignore_index_settings": ["index.lifecycle.name", "index.lifecycle.rollover_alias"]})
                restore_s += time.time() - t0
                got = counts(prefix + "*")
                bad += [n for n in batch if not count_ok(*man["counts"][n], got.get(prefix + n, -1))]
                failed_shards += res["snapshot"]["shards"]["failed"]
                restored += len(got)
                docs += sum(got.values())
            finally:
                call("DELETE", ",".join(prefix + n for n in batch) + f"?ignore_unavailable=true&{SLOW}&timeout=10m", timeout=660)
        left = counts(prefix + "*")
        rep.update({"snapshot": man["snapshot"], "restore_seconds": round(restore_s, 1), "indices_expected": len(names),
                    "indices_restored": restored, "documents_restored": docs, "failed_shards": failed_shards,
                    "indices_with_wrong_count": bad, "renamed_copies_deleted": not left,
                    "ok": not bad and not left and failed_shards == 0 and restored == len(names)})
        rep["cluster_status_after"] = call("GET", "_cluster/health")["status"]
    prev = json.loads(DRILL_EVIDENCE.read_text(encoding="utf-8")) if DRILL_EVIDENCE.is_file() else {}
    rep["seconds"] = round(time.time() - started, 1)
    rep["scheduled_tasks_registered"] = scheduled_tasks()
    rep["scope"] = ("Restores every sentinel-* index from the latest snapshot under new names in the same cluster and compares "
                    "document counts. It is not a rebuild on a second machine.")
    rep["history"] = (prev.get("history") or [])[-29:] + [{"utc": now(), "ok": rep["ok"], "gate_ok": gate["ok"]}]
    write_json(DRILL_EVIDENCE, rep)
    log(f"drill ok={rep['ok']} gate={gate['ok']} restored={rep.get('indices_restored')}")
    return rep["ok"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("job", choices=["backup", "drill", "verify"])
    ap.add_argument("--if-due", action="store_true", help="backup only: skip if one succeeded since the latest 13:00")
    args = ap.parse_args()
    job = args.job
    try:
        if job == "backup" and args.if_due and BACKUP_EVIDENCE.is_file():
            if not backup_due(json.loads(BACKUP_EVIDENCE.read_text(encoding="utf-8")).get("history") or [], datetime.now().astimezone()):
                return 0
        wait_ready()
        if job == "verify":
            g = integrity_gate()
            log("verify " + json.dumps(g))
            return 0 if g["ok"] else 1
        ok = backup() if job == "backup" else drill()
        if job == "drill":  # keep the asset and supplier registers fresh with the same weekly run
            for reg in ("asset_register.py", "supplier_register.py"):
                subprocess.run([sys.executable, str(ROOT / "scripts" / reg)], creationflags=0x08000000)
        return 0 if ok else 1
    except Exception as exc:
        log(f"{job} FAILED {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
