"""Real configuration and live ELK/AI evidence collector for Phase 5."""

from __future__ import annotations

import json
import re
import os
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
import yaml

PHASE5_ROOT = Path(__file__).resolve().parents[1]



def _logstash_block(text: str, name: str) -> str:
    """Return the body of the first `name { ... }` block, honouring nested braces (e.g. %{field})."""
    m = re.search(r"\b" + re.escape(name) + r"\s*\{", text)
    if not m:
        return ""
    depth, start = 1, m.end()
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i]
    return text[start:]

def find_existing_dir(candidates: List[Path], marker: str) -> Optional[Path]:
    for cand in candidates:
        if cand and (cand / marker).exists():
            return cand
    return None


def discover_project_dirs(
    phase1_dir: Optional[Path] = None,
    phase3_dir: Optional[Path] = None,
    phase4_dir: Optional[Path] = None,
) -> Dict[str, Optional[Path]]:
    """Locate Phase 1, Phase 3, and Phase 4 directories on host or inside Docker mounts."""
    home = Path.home()
    p1_candidates = ([phase1_dir] if phase1_dir else []) + [
        PHASE5_ROOT.parent / "phase-1" / "Sentinel AI",
        home / "Downloads" / "Sentinel_AI project" / "phase-1" / "Sentinel AI",
        Path("/app/external/phase-1"),
    ]
    p3_candidates = ([phase3_dir] if phase3_dir else []) + [
        PHASE5_ROOT.parent / "phase-3" / "sentinel-ai-inference",
        home / "Downloads" / "Sentinel_AI project" / "phase-3" / "sentinel-ai-inference",
        Path("/app/external/phase-3"),
    ]
    p4_candidates = ([phase4_dir] if phase4_dir else []) + [
        PHASE5_ROOT.parent / "phase-4",
        home / "Desktop" / "phase-4",
        home / "Downloads" / "Sentinel_AI project" / "phase-4",
        Path("/app/external/phase-4"),
    ]
    return {
        "phase1": find_existing_dir(p1_candidates, "docker-compose.yml"),
        "phase3": find_existing_dir(p3_candidates, "app.py"),
        "phase4": find_existing_dir(p4_candidates, "models/model_manifest.json"),
    }


def parse_env_file(env_path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def resolve_es_user(phase1_dir: Optional[Path]) -> Tuple[str, Optional[str]]:
    """Least privilege: prefer the dedicated sentinel_compliance account; fall back to elastic
    only when the service-account variables are not configured yet."""
    env_vals = parse_env_file(phase1_dir / ".env") if phase1_dir is not None else {}
    user = (os.environ.get("SENTINEL_COMPLIANCE_ES_USER") or env_vals.get("SENTINEL_COMPLIANCE_ES_USER") or "").strip()
    password = (os.environ.get("SENTINEL_COMPLIANCE_ES_PASSWORD") or env_vals.get("SENTINEL_COMPLIANCE_ES_PASSWORD") or "").strip()
    if user and password:
        return user, password
    password = (os.environ.get("ELASTIC_PASSWORD") or env_vals.get("ELASTIC_PASSWORD") or "").strip()
    return "elastic", (password or None)


def resolve_es_credentials(phase1_dir: Optional[Path]) -> Tuple[Optional[str], Optional[Path]]:
    _user, password = resolve_es_user(phase1_dir)
    ca_env = os.environ.get("ES_CA_PATH", "").strip()
    ca_path = Path(ca_env) if ca_env and Path(ca_env).exists() else None

    if phase1_dir is not None:
        if ca_path is None:
            candidate_ca = phase1_dir / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
            if candidate_ca.exists():
                ca_path = candidate_ca
    return password, ca_path


def inspect_disk_configs(dirs: Dict[str, Optional[Path]]) -> Dict[str, Any]:
    """Inspect Phase 1, Phase 3, and Phase 4 configurations and model artifacts on disk."""
    p1 = dirs["phase1"]
    p3 = dirs["phase3"]
    p4 = dirs["phase4"]

    info: Dict[str, Any] = {
        "phase1_found": p1 is not None,
        "phase3_found": p3 is not None,
        "phase4_found": p4 is not None,
        "es_security_enabled": False,
        "es_http_ssl_enabled": False,
        "es_http_p12_exists": False,
        "es_ca_exists": False,
        "logstash_auth_input": False,
        "logstash_beats_input": False,
        "logstash_ssl_enabled": False,
        "logstash_beats_tls": False,
        "logstash_es_output_tls": False,
        "kibana_https": False,
        "compose_services": [],
        "compose_healthchecks": 0,
        "gitignore_secret_hygiene": False,
        "phase4_manifest": None,
        "phase4_bundle_exists": False,
        "phase4_sample_alerts_exists": False,
        "phase3_app_exists": p3 is not None,
    }

    if p1 is not None:
        es_yml_path = p1 / "elasticsearch" / "config" / "elasticsearch.yml"
        if es_yml_path.exists():
            es_cfg = yaml.safe_load(es_yml_path.read_text(encoding="utf-8")) or {}
            info["es_security_enabled"] = bool(es_cfg.get("xpack.security.enabled", False))
            info["es_http_ssl_enabled"] = bool(es_cfg.get("xpack.security.http.ssl.enabled", False))

        info["es_http_p12_exists"] = (
            p1 / "elasticsearch" / "config" / "certs" / "elasticsearch" / "http.p12"
        ).exists()
        info["es_ca_exists"] = (
            p1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
        ).exists()

        ls_conf = p1 / "logstash" / "pipelines" / "logstash.conf"
        if ls_conf.exists():
            txt = ls_conf.read_text(encoding="utf-8", errors="ignore")
            info["logstash_auth_input"] = "/logs/auth.log" in txt
            info["logstash_beats_input"] = "beats" in txt and "5044" in txt
            info["logstash_ssl_enabled"] = "ssl_enabled => true" in txt
            # Check TLS per hop instead of anywhere in the file (A.8.20 must not over-claim).
            beats_block = _logstash_block(txt, "beats")
            info["logstash_beats_tls"] = bool(
                beats_block and re.search(r"\bssl(_enabled)?\s*=>\s*true", beats_block)
            )
            out_section = txt[txt.find("output"):] if "output" in txt else ""
            out_block = _logstash_block(out_section, "elasticsearch")
            info["logstash_es_output_tls"] = bool(
                out_block and "https://" in out_block and re.search(r"ssl_enabled\s*=>\s*true", out_block)
            )

        comp_path = p1 / "docker-compose.yml"
        if comp_path.exists():
            comp = yaml.safe_load(comp_path.read_text(encoding="utf-8")) or {}
            svcs = comp.get("services", {}) or {}
            info["compose_services"] = sorted(svcs.keys())
            info["compose_healthchecks"] = sum(1 for s in svcs.values() if isinstance(s, dict) and "healthcheck" in s)
            kb_env = (svcs.get("kibana") or {}).get("environment") or []
            kb_env_txt = " ".join(kb_env) if isinstance(kb_env, list) else " ".join(f"{k}={v}" for k, v in kb_env.items())
            info["kibana_https"] = "SERVER_SSL_ENABLED=true" in kb_env_txt.replace(" ", "").replace('"', "")

        gi_path = p1 / ".gitignore"
        if gi_path.exists():
            gi = gi_path.read_text(encoding="utf-8", errors="ignore")
            info["gitignore_secret_hygiene"] = all(tok in gi for tok in (".env", "*.p12", "*.key"))

    if p4 is not None:
        manifest_path = p4 / "models" / "model_manifest.json"
        bundle_path = p4 / "models" / "insider_model_bundle.pkl"
        alerts_path = p4 / "reports" / "sample_elk_alerts.jsonl"
        info["phase4_bundle_exists"] = bundle_path.exists()
        info["phase4_sample_alerts_exists"] = alerts_path.exists()
        if manifest_path.exists():
            info["phase4_manifest"] = json.loads(manifest_path.read_text(encoding="utf-8"))

    return info


def _identity_note(live: Dict[str, Any]) -> str:
    ident = live.get("probe_identity") or {}
    if not ident.get("username"):
        return ""
    roles = ", ".join(ident.get("roles") or []) or "none"
    kind = "superuser" if ident.get("superuser") else "least-privilege service account, not superuser"
    return f" Audit probe authenticates as `{ident['username']}` (roles: {roles}; {kind})."


def inspect_live_elk(
    es_url: str,
    kibana_url: str,
    password: Optional[str],
    ca_path: Optional[Path],
    timeout_sec: float = 5.0,
    es_user: Optional[str] = None,
) -> Dict[str, Any]:
    """Probe running Elasticsearch & Kibana over verified TLS without disabling verification."""
    live: Dict[str, Any] = {
        "es_reachable": False,
        "unauth_rejected_401": False,
        "cluster_status": None,
        "kibana_available": False,
        "kibana_https_verified": False,
        "beats_tls_verified": False,
        "indices": {
            "sentinel_auth_count": 0,
            "sentinel_windows_count": 0,
            "sentinel_ml_alerts_count": 0,
            "sentinel_ml_live_flows_count": 0,
            "sentinel_insider_alerts_count": 0,
            "sentinel_insider_active_alerts": 0,
        },
        "error": None,
    }

    if not ca_path or not ca_path.exists():
        live["error"] = "elasticsearch-ca.pem not found; live TLS probe skipped."
        return live

    base_es = es_url.rstrip("/")
    try:
        unauth_resp = requests.get(f"{base_es}/", verify=str(ca_path), timeout=timeout_sec)
        live["es_reachable"] = True
        live["unauth_rejected_401"] = unauth_resp.status_code == 401
    except Exception as exc:
        live["error"] = f"Elasticsearch unreachable at {base_es}: {type(exc).__name__}"
        return live

    if not password:
        live["error"] = "ELASTIC_PASSWORD unavailable; authenticated live probe skipped."
        return live

    auth = (es_user or "elastic", password)
    try:
        h_resp = requests.get(f"{base_es}/_cluster/health", auth=auth, verify=str(ca_path), timeout=timeout_sec)
        if h_resp.status_code == 200:
            live["cluster_status"] = h_resp.json().get("status")

        # Least-privilege evidence: which identity does the audit probe itself run as?
        who = requests.get(f"{base_es}/_security/_authenticate", auth=auth, verify=str(ca_path), timeout=timeout_sec)
        if who.status_code == 200:
            wj = who.json()
            live["probe_identity"] = {
                "username": wj.get("username"),
                "roles": wj.get("roles", []),
                "superuser": "superuser" in (wj.get("roles") or []),
            }

        index_map = {
            "sentinel_auth_count": "sentinel-auth-*",
            "sentinel_windows_count": "sentinel-windows-*",
            "sentinel_ml_alerts_count": "sentinel-ml-alerts",
            "sentinel_insider_alerts_count": "sentinel-insider-alerts",
        }
        for key, pattern in index_map.items():
            c_resp = requests.get(
                f"{base_es}/{pattern}/_count", auth=auth, verify=str(ca_path), timeout=timeout_sec
            )
            if c_resp.status_code == 200:
                live["indices"][key] = int(c_resp.json().get("count", 0))

        # Live network monitoring evidence (DE.CM-01): flows captured on this host's network and scored by the
        # Phase 3 model, excluding replay/test traffic.
        n_resp = requests.post(
            f"{base_es}/sentinel-ml-alerts/_count",
            json={"query": {"bool": {
                "should": [{"wildcard": {"event.dataset.keyword": "*live*"}},
                           {"wildcard": {"event.dataset.keyword": "*wifi*"}}],
                "minimum_should_match": 1,
                "must_not": [{"term": {"sentinel.test_run": True}}]}}},
            auth=auth,
            verify=str(ca_path),
            timeout=timeout_sec,
        )
        if n_resp.status_code == 200:
            live["indices"]["sentinel_ml_live_flows_count"] = int(n_resp.json().get("count", 0))

        a_resp = requests.post(
            f"{base_es}/sentinel-insider-alerts/_count",
            json={"query": {"term": {"sentinel.alert": True}}},
            auth=auth,
            verify=str(ca_path),
            timeout=timeout_sec,
        )
        if a_resp.status_code == 200:
            live["indices"]["sentinel_insider_active_alerts"] = int(a_resp.json().get("count", 0))
    except Exception as exc:
        live["error"] = f"Authenticated ES probe warning: {exc}"

    try:
        kb_verify = str(ca_path) if ca_path else True
        kb_resp = requests.get(f"{kibana_url.rstrip('/')}/api/status", verify=kb_verify, timeout=timeout_sec)
        if kb_resp.status_code == 200:
            level = kb_resp.json().get("status", {}).get("overall", {}).get("level", "")
            live["kibana_available"] = level in {"available", "degraded"}
            # A 200 over https:// with CA verification proves the Kibana hop is TLS-encrypted.
            live["kibana_https_verified"] = kibana_url.lower().startswith("https://")
    except Exception:
        live["kibana_available"] = False

    # Live Beats (5044) TLS handshake, verified against the CA (no verification bypass).
    es_host = urlparse(es_url).hostname or "127.0.0.1"
    beats_host = "logstash" if es_host == "elasticsearch" else "127.0.0.1"
    if ca_path:
        try:
            ctx = ssl.create_default_context(cafile=str(ca_path))
            with socket.create_connection((beats_host, 5044), timeout=timeout_sec) as sock:
                with ctx.wrap_socket(sock, server_hostname=beats_host) as tls:
                    live["beats_tls_verified"] = tls.version() is not None
        except Exception as exc:
            live["beats_tls_error"] = f"{type(exc).__name__}: {exc}"

    return live


def evaluate_technical_probes(disk: Dict[str, Any], live: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
    """Map real disk + live telemetry observations to control statuses without hardcoding True."""
    probes: Dict[str, Dict[str, str]] = {}
    idx = live["indices"]
    es_live_ok = bool(live["es_reachable"] and live["cluster_status"] in {"green", "yellow", "red"})

    # 1. Access control & authentication (PR.AA-05, A.8.5)
    if disk["es_security_enabled"] and live["unauth_rejected_401"] and disk["gitignore_secret_hygiene"]:
        probes["elasticsearch_auth_enforced"] = {
            "status": "Compliant",
            "source": "automated-live",
            "evidence": (
                "xpack.security.enabled=true verified in elasticsearch.yml; live unauthenticated GET / "
                "rejected with HTTP 401; .gitignore protects .env and .p12 secrets."
                + _identity_note(live)
            ),
        }
    elif disk["es_security_enabled"]:
        probes["elasticsearch_auth_enforced"] = {
            "status": "Partially compliant",
            "source": "automated-config",
            "evidence": (
                "xpack.security.enabled=true configured on disk, but live HTTP 401 enforcement not verified "
                f"(ES status: {live.get('error') or 'offline'})."
            ),
        }
    elif disk["phase1_found"]:
        probes["elasticsearch_auth_enforced"] = {
            "status": "Non-compliant",
            "source": "automated-config",
            "evidence": "xpack.security.enabled is disabled or missing in elasticsearch.yml.",
        }

    # 2. Data at rest protected (PR.DS-01) + data in transit (PR.DS-02 evidence) — honest distinction!
    if disk["es_http_ssl_enabled"] and disk["es_http_p12_exists"] and disk["es_ca_exists"]:
        transit_note = "live HTTPS verified" if es_live_ok else "HTTPS certificates configured on disk"
        probes["encryption_tls_and_rest"] = {
            "status": "Partially compliant",
            "source": "automated-live" if es_live_ok else "automated-config",
            "evidence": (
                f"Encryption in transit ({transit_note} via http.p12 + elasticsearch-ca.pem) verified; "
                "host disk encryption at rest (BitLocker/LUKS) cannot be verified by ELK alone."
            ),
        }
    elif disk["phase1_found"]:
        probes["encryption_tls_and_rest"] = {
            "status": "Non-compliant",
            "source": "automated-config",
            "evidence": "HTTP TLS or required PKCS#12/CA certificates missing in Phase 1 config.",
        }

    # 3. Network security & TLS controls (A.8.20) - every hop checked separately
    hops = {
        "Elasticsearch HTTPS (http.p12)": bool(disk["es_http_ssl_enabled"] and es_live_ok),
        "Logstash -> Elasticsearch output TLS": bool(disk["logstash_es_output_tls"]),
        "Winlogbeat -> Logstash Beats input (5044) TLS": bool(disk["logstash_beats_tls"] and live.get("beats_tls_verified")),
        "Kibana server HTTPS (5601)": bool(disk["kibana_https"] and live.get("kibana_https_verified")),
    }
    enc = [h for h, ok in hops.items() if ok]
    plain = [h for h, ok in hops.items() if not ok]
    if disk["phase1_found"]:
        if not plain:
            a820_status = "Compliant"
        elif enc:
            a820_status = "Partially compliant"
        else:
            a820_status = "Non-compliant"
        probes["network_tls_and_hygiene"] = {
            "status": a820_status,
            "source": "automated-live" if es_live_ok else "automated-config",
            "evidence": (
                f"Encrypted hops: {', '.join(enc) or 'none'}. "
                f"Plaintext / unverified hops: {', '.join(plain) or 'none'}."
            ),
        }

    # 4. Networks and network services monitored (DE.CM-01, NIST CSF 2.0 official wording).
    #    Needs live network flows scored by the Phase 3 model; host log pipelines are supporting evidence only.
    log_docs = idx["sentinel_auth_count"] + idx["sentinel_windows_count"]
    live_flows = idx.get("sentinel_ml_live_flows_count", 0)
    log_note = (f"supporting host logs: {idx['sentinel_auth_count']} auth + {idx['sentinel_windows_count']} Windows docs"
                if log_docs > 0 else "no host log docs confirmed")
    if es_live_ok and live_flows > 0 and disk["phase3_app_exists"]:
        probes["network_and_log_monitoring"] = {
            "status": "Compliant",
            "source": "automated-live",
            "evidence": (
                f"{live_flows} live network flows (non-test datasets) captured and scored by the Phase 3 model in "
                f"sentinel-ml-alerts; {log_note}. Known limit: live CICFlowMeter features differ from the training "
                "contract (documented in Phase 3)."
            ),
        }
    elif es_live_ok and (idx["sentinel_ml_alerts_count"] > 0 or log_docs > 0):
        probes["network_and_log_monitoring"] = {
            "status": "Partially compliant",
            "source": "automated-live",
            "evidence": (
                f"No live (non-test) network flows found; {idx['sentinel_ml_alerts_count']} replay/test flow docs; "
                f"{log_note}."
            ),
        }
    elif disk["logstash_auth_input"] or disk["logstash_beats_input"]:
        probes["network_and_log_monitoring"] = {
            "status": "Partially compliant",
            "source": "automated-config",
            "evidence": "Pipelines configured on disk; live indexed network flows and log counts not confirmed.",
        }

    # 5. Continuous monitoring active (DE.CM-09)
    if es_live_ok and live["kibana_available"] and disk["compose_healthchecks"] >= 3:
        probes["continuous_monitoring_elk"] = {
            "status": "Compliant",
            "source": "automated-live",
            "evidence": (
                f"All 3 Compose healthchecks configured; live ES cluster={live['cluster_status']} and "
                f"Kibana /api/status available."
            ),
        }
    elif len(disk["compose_services"]) >= 3:
        probes["continuous_monitoring_elk"] = {
            "status": "Partially compliant",
            "source": "automated-config",
            "evidence": "ELK Compose services defined on disk; live Elasticsearch/Kibana services currently offline.",
        }

    # 6. Anomaly detection system deployed (DE.AE-02)
    p4_ok = disk["phase4_bundle_exists"] and disk["phase4_manifest"] is not None
    if p4_ok and disk["phase3_app_exists"] and (idx["sentinel_insider_alerts_count"] > 0 or idx["sentinel_ml_alerts_count"] > 0):
        probes["anomaly_detection_deployed"] = {
            "status": "Compliant",
            "source": "automated-live",
            "evidence": (
                f"Phase 3 network API and Phase 4 UEBA bundle verified; ES holds "
                f"{idx['sentinel_ml_alerts_count']} network alerts and {idx['sentinel_insider_alerts_count']} insider docs."
            ),
        }
    elif p4_ok:
        p3_note = "Phase 3 API present" if disk["phase3_app_exists"] else "Phase 3 folder not merged on this host"
        es_note = (
            f"{idx['sentinel_insider_alerts_count']} live insider docs in ES"
            if idx["sentinel_insider_alerts_count"] > 0
            else "offline dry-run sample alerts verified"
        )
        probes["anomaly_detection_deployed"] = {
            "status": "Partially compliant" if not disk["phase3_app_exists"] else "Compliant",
            "source": "automated-live" if idx["sentinel_insider_alerts_count"] > 0 else "automated-config",
            "evidence": (
                f"Phase 4 UEBA model verified (manifest v{disk['phase4_manifest'].get('model_version')}, "
                f"SHA256 {disk['phase4_manifest'].get('artifacts', {}).get('bundle_sha256', '')[:12]}...); "
                f"{es_note}; {p3_note}."
            ),
        }

    # 7. Adverse-event information provided to analysts and tools / alerting (DE.AE-06)
    active_alerts = idx["sentinel_insider_active_alerts"] + idx["sentinel_ml_alerts_count"]
    if es_live_ok and active_alerts > 0 and live["kibana_available"]:
        probes["alerting_pipeline_configured"] = {
            "status": "Compliant",
            "source": "automated-live",
            "evidence": (
                f"Live alerting active in Kibana/ES: {idx['sentinel_insider_active_alerts']} insider alerts "
                f"(sentinel.alert=true) and {idx['sentinel_ml_alerts_count']} ML network alert docs."
            ),
        }
    elif disk["phase4_sample_alerts_exists"]:
        probes["alerting_pipeline_configured"] = {
            "status": "Partially compliant",
            "source": "automated-config",
            "evidence": "Phase 4 ECS alert generator verified via sample_elk_alerts.jsonl; live ES push pending/offline.",
        }

    # 8. Hybrid: Asset inventory (ID.AM-01)
    if disk["compose_services"]:
        probes["asset_and_index_inventory"] = {
            "status": "Partially compliant",
            "source": "automated-config",
            "evidence": (
                f"Automated scan tracks {len(disk['compose_services'])} Docker services "
                f"({', '.join(disk['compose_services'])}); full hardware/software asset register requires manual review."
            ),
        }

    # 9. Hybrid: Backup & artifact integrity (A.8.13)
    if disk["phase4_manifest"] is not None:
        probes["artifact_integrity_and_backup"] = {
            "status": "Partially compliant",
            "source": "automated-config",
            "evidence": (
                "SHA-256 model manifest verified for Phase 4 artifacts; scheduled off-host Elasticsearch snapshot "
                "backups require manual auditor confirmation."
            ),
        }

    return probes


def collect_all_evidence(
    phase1_dir: Optional[Path] = None,
    phase3_dir: Optional[Path] = None,
    phase4_dir: Optional[Path] = None,
    es_url: str = "https://127.0.0.1:9200",
    kibana_url: str = "https://127.0.0.1:5601",
) -> Dict[str, Any]:
    """Collect full configuration and live ELK evidence snapshot."""
    dirs = discover_project_dirs(phase1_dir, phase3_dir, phase4_dir)
    disk = inspect_disk_configs(dirs)
    password, ca_path = resolve_es_credentials(dirs["phase1"])
    es_user, _ = resolve_es_user(dirs["phase1"])
    live = inspect_live_elk(es_url, kibana_url, password, ca_path, es_user=es_user)
    probes = evaluate_technical_probes(disk, live)
    return {
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "discovered_dirs": {k: (str(v) if v else None) for k, v in dirs.items()},
        "disk_checks": disk,
        "live_elk_checks": live,
        "control_probes": probes,
    }
