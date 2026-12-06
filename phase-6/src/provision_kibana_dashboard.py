"""Provision the consolidated Sentinel-AI Unified Executive Dashboard in Kibana 9.5.2."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Tuple

import requests

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aggregator import discover_paths, load_elastic_credentials  # noqa: E402

# Kibana serves HTTPS signed by the Sentinel CA; main() points this at the CA PEM.
KB_VERIFY: Any = True

DASHBOARD_ID = "sentinel-ai-unified-executive-v1"
DASHBOARD_TITLE = "Sentinel-AI Unified Executive Dashboard (Phases 1-5)"


def _stable_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"sentinel-ai.{seed}"))


def _build_terms_pie_panel(
    panel_seed: str,
    title: str,
    data_view_id: str,
    field: str,
    grid: Dict[str, Any],
    size: int = 8,
    kuery: str = "",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    panel_id = _stable_uuid(f"panel-{panel_seed}")
    layer_id = _stable_uuid(f"layer-{panel_seed}")
    group_col = _stable_uuid(f"grp-{panel_seed}")
    metric_col = _stable_uuid(f"met-{panel_seed}")

    panel = {
        "type": "vis",
        "embeddableConfig": {
            "attributes": {
                "title": title,
                "visualizationType": "lnsPie",
                "references": [
                    {
                        "type": "index-pattern",
                        "id": data_view_id,
                        "name": f"indexpattern-datasource-layer-{layer_id}",
                    }
                ],
                "state": {
                    "visualization": {
                        "shape": "donut",
                        "layers": [
                            {
                                "layerId": layer_id,
                                "primaryGroups": [group_col],
                                "metrics": [metric_col],
                                "numberDisplay": "percent",
                                "categoryDisplay": "default",
                                "legendDisplay": "default",
                                "nestedLegend": False,
                                "layerType": "data",
                                "colorMapping": {
                                    "assignments": [],
                                    "specialAssignments": [
                                        {
                                            "rules": [{"type": "other"}],
                                            "color": {"type": "loop"},
                                            "touched": False,
                                        }
                                    ],
                                    "paletteId": "default",
                                    "colorMode": {"type": "categorical"},
                                },
                            }
                        ],
                    },
                    "query": {"query": kuery, "language": "kuery"},
                    "filters": [],
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columns": {
                                        group_col: {
                                            "label": f"Top {size} values of {field}",
                                            "dataType": "string",
                                            "operationType": "terms",
                                            "sourceField": field,
                                            "isBucketed": True,
                                            "params": {
                                                "size": size,
                                                "orderBy": {"type": "column", "columnId": metric_col},
                                                "orderDirection": "desc",
                                                "otherBucket": True,
                                                "missingBucket": False,
                                                "parentFormat": {"id": "terms"},
                                                "include": [],
                                                "exclude": [],
                                                "includeIsRegex": False,
                                                "excludeIsRegex": False,
                                            },
                                        },
                                        metric_col: {
                                            "label": "Count of records",
                                            "dataType": "number",
                                            "operationType": "count",
                                            "isBucketed": False,
                                            "sourceField": "___records___",
                                            "params": {"emptyAsNull": True},
                                        },
                                    },
                                    "columnOrder": [group_col, metric_col],
                                    "sampling": 1,
                                    "ignoreGlobalFilters": False,
                                    "incompleteColumns": {},
                                }
                            }
                        },
                        "indexpattern": {"layers": {}},
                        "textBased": {"layers": {}},
                    },
                    "internalReferences": [],
                    "adHocDataViews": {},
                },
                "version": 2,
            }
        },
        "panelIndex": panel_id,
        "gridData": {**grid, "i": panel_id},
    }
    ref = {
        "type": "index-pattern",
        "id": data_view_id,
        "name": f"{panel_id}:indexpattern-datasource-layer-{layer_id}",
    }
    return panel, ref


def _build_terms_bar_panel(
    panel_seed: str,
    title: str,
    data_view_id: str,
    x_field: str,
    grid: Dict[str, Any],
    series_type: str = "bar_horizontal",
    metric_op: str = "count",
    metric_field: str = "___records___",
    metric_label: str = "Count of records",
    size: int = 8,
    kuery: str = "",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    panel_id = _stable_uuid(f"panel-{panel_seed}")
    layer_id = _stable_uuid(f"layer-{panel_seed}")
    x_col = _stable_uuid(f"x-{panel_seed}")
    y_col = _stable_uuid(f"y-{panel_seed}")

    panel = {
        "type": "vis",
        "embeddableConfig": {
            "attributes": {
                "title": title,
                "visualizationType": "lnsXY",
                "references": [
                    {
                        "type": "index-pattern",
                        "id": data_view_id,
                        "name": f"indexpattern-datasource-layer-{layer_id}",
                    }
                ],
                "state": {
                    "visualization": {
                        "title": title,
                        "legend": {"isVisible": True, "position": "bottom", "layout": "list"},
                        "valueLabels": "show",
                        "preferredSeriesType": series_type,
                        "layers": [
                            {
                                "layerId": layer_id,
                                "accessors": [y_col],
                                "position": "top",
                                "seriesType": series_type,
                                "showGridlines": False,
                                "layerType": "data",
                                "colorMapping": {
                                    "assignments": [],
                                    "specialAssignments": [
                                        {
                                            "rules": [{"type": "other"}],
                                            "color": {"type": "loop"},
                                            "touched": False,
                                        }
                                    ],
                                    "paletteId": "default",
                                    "colorMode": {"type": "categorical"},
                                },
                                "xAccessor": x_col,
                            }
                        ],
                    },
                    "query": {"query": kuery, "language": "kuery"},
                    "filters": [],
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columns": {
                                        x_col: {
                                            "label": f"Top {size} values of {x_field}",
                                            "dataType": "string",
                                            "operationType": "terms",
                                            "sourceField": x_field,
                                            "isBucketed": True,
                                            "params": {
                                                "size": size,
                                                "orderBy": {"type": "column", "columnId": y_col},
                                                "orderDirection": "desc",
                                                "otherBucket": False,
                                                "missingBucket": False,
                                                "parentFormat": {"id": "terms"},
                                                "include": [],
                                                "exclude": [],
                                                "includeIsRegex": False,
                                                "excludeIsRegex": False,
                                            },
                                        },
                                        y_col: {
                                            "label": metric_label,
                                            "dataType": "number",
                                            "operationType": metric_op,
                                            "isBucketed": False,
                                            "sourceField": metric_field,
                                            "params": {"emptyAsNull": True},
                                        },
                                    },
                                    "columnOrder": [x_col, y_col],
                                    "sampling": 1,
                                    "ignoreGlobalFilters": False,
                                    "incompleteColumns": {},
                                }
                            }
                        },
                        "indexpattern": {"layers": {}},
                        "textBased": {"layers": {}},
                    },
                    "internalReferences": [],
                    "adHocDataViews": {},
                },
                "version": 2,
            }
        },
        "panelIndex": panel_id,
        "gridData": {**grid, "i": panel_id},
    }
    ref = {
        "type": "index-pattern",
        "id": data_view_id,
        "name": f"{panel_id}:indexpattern-datasource-layer-{layer_id}",
    }
    return panel, ref


def ensure_data_views(kb_url: str, auth: Tuple[str, str]) -> Dict[str, str]:
    """Resolve or create Kibana data views by index pattern title."""
    r = requests.get(f"{kb_url}/api/data_views", auth=auth, verify=KB_VERIFY, timeout=15)
    r.raise_for_status()
    existing = r.json().get("data_view", [])
    by_title: Dict[str, List[Dict[str, Any]]] = {}
    for dv in existing:
        by_title.setdefault(dv.get("title", ""), []).append(dv)

    needed = {
        "auth": ("sentinel-auth-*", "@timestamp"),
        "ml": ("sentinel-ml-alerts", "@timestamp"),
        "insider": ("sentinel-insider-alerts", "@timestamp"),
        "compliance": ("sentinel-compliance-*", "@timestamp"),
    }
    resolved: Dict[str, str] = {}
    for key, (pattern, time_field) in needed.items():
        matches = by_title.get(pattern, [])
        if matches:
            # Prefer data view whose name matches pattern cleanly
            preferred = next((m for m in matches if m.get("name") == pattern), matches[0])
            resolved[key] = preferred["id"]
        else:
            cr = requests.post(
                f"{kb_url}/api/data_views/data_view",
                auth=auth,
                headers={"kbn-xsrf": "true"},
                json={"data_view": {"title": pattern, "name": pattern, "timeFieldName": time_field}},
                verify=KB_VERIFY,
                timeout=15,
            )
            cr.raise_for_status()
            resolved[key] = cr.json()["data_view"]["id"]
    return resolved


def provision_dashboard(kb_url: str, auth: Tuple[str, str]) -> Dict[str, Any]:
    dv_ids = ensure_data_views(kb_url, auth)

    panel_specs = [
        _build_terms_pie_panel(
            "p1-auth-status",
            "Phase 1: Auth Outcomes (sentinel-auth-*)",
            dv_ids["auth"],
            "status.keyword",
            {"x": 0, "y": 0, "w": 16, "h": 14},
        ),
        _build_terms_pie_panel(
            "p3-ml-prediction",
            "Phase 3: Network AI Predictions (ATTACK vs BENIGN)",
            dv_ids["ml"],
            "sentinel.prediction.keyword",
            {"x": 16, "y": 0, "w": 16, "h": 14},
        ),
        _build_terms_pie_panel(
            "p5-compliance-status",
            "Phase 5: Compliance Control Statuses",
            dv_ids["compliance"],
            "compliance.status.keyword",
            {"x": 32, "y": 0, "w": 16, "h": 14},
            kuery="event.dataset : sentinel.compliance_control",
        ),
        _build_terms_bar_panel(
            "p3-threat-types",
            "Phase 3: Top Network Threat Types / Families",
            dv_ids["ml"],
            "sentinel.threat_type.keyword",
            {"x": 0, "y": 14, "w": 24, "h": 15},
            series_type="bar_horizontal",
            size=8,
        ),
        _build_terms_bar_panel(
            "p4-insider-severity",
            "Phase 4: Insider UEBA Severity Breakdown",
            dv_ids["insider"],
            "sentinel.severity.keyword",
            {"x": 24, "y": 14, "w": 12, "h": 15},
            series_type="bar_stacked",
            size=6,
        ),
        _build_terms_bar_panel(
            "p4-top-risky-users",
            "Phase 4: Top Risky Users (Max UEBA Risk Score)",
            dv_ids["insider"],
            "user.name.keyword",
            {"x": 36, "y": 14, "w": 12, "h": 15},
            series_type="bar_horizontal",
            metric_op="max",
            metric_field="sentinel.risk_score",
            metric_label="Max Risk Score",
            size=8,
        ),
    ]

    panels = [p for p, _ in panel_specs]
    refs = [r for _, r in panel_specs]

    payload = {
        "attributes": {
            "title": DASHBOARD_TITLE,
            "description": (
                "Consolidated Sentinel-AI Executive Dashboard combining Phase 1 Auth Telemetry, "
                "Phase 3 Network ML Predictions, Phase 4 Insider UEBA Alerts, and Phase 5 Compliance Controls."
            ),
            "optionsJSON": json.dumps(
                {
                    "autoApplyFilters": True,
                    "hidePanelBorders": False,
                    "hidePanelTitles": False,
                    "syncColors": False,
                    "syncCursor": True,
                    "syncTooltips": False,
                    "useMargins": True,
                }
            ),
            "panelsJSON": json.dumps(panels),
            "timeFrom": "now-90d",
            "timeTo": "now",
            "timeRestore": True,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
            },
        },
        "references": refs,
    }

    resp = requests.post(
        f"{kb_url}/api/saved_objects/dashboard/{DASHBOARD_ID}?overwrite=true",
        auth=auth,
        headers={"kbn-xsrf": "true", "Content-Type": "application/json"},
        json=payload,
        verify=KB_VERIFY,
        timeout=20,
    )
    resp.raise_for_status()

    verify = requests.get(
        f"{kb_url}/api/saved_objects/dashboard/{DASHBOARD_ID}",
        auth=auth,
        verify=KB_VERIFY,
        timeout=15,
    )
    verify.raise_for_status()
    vjson = verify.json()
    return {
        "status": "ok",
        "dashboard_id": vjson.get("id"),
        "title": vjson.get("attributes", {}).get("title"),
        "panel_count": len(json.loads(vjson.get("attributes", {}).get("panelsJSON", "[]"))),
        "data_views": dv_ids,
        "url": f"https://localhost:5601/app/dashboards#/view/{DASHBOARD_ID}",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision consolidated Kibana dashboard for Phase 6.")
    parser.add_argument("--kibana-url", default=os.environ.get("KIBANA_URL", "https://localhost:5601"))
    args = parser.parse_args()

    paths = discover_paths()
    global KB_VERIFY
    KB_VERIFY = str(paths["ca_path"]) if paths.get("ca_path") else True
    auth = load_elastic_credentials(paths["phase1"], role="admin")
    result = provision_dashboard(args.kibana_url.rstrip("/"), auth)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
