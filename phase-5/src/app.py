"""Standalone Dockerized HTTP Microservice for Sentinel-AI Phase 5 Compliance Auditing."""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

SRC_DIR = Path(__file__).resolve().parent
PHASE5_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from run_compliance_audit import run_audit  # noqa: E402

CATALOG_PATH = PHASE5_ROOT / "config" / "controls_catalog.json"
MANUAL_CSV = PHASE5_ROOT / "data" / "manual_evidence.csv"
REPORTS_DIR = PHASE5_ROOT / "reports"


class ComplianceHandler(BaseHTTPRequestHandler):
    server_version = "SentinelCompliance/1.0"

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_html(self, code: int, html_text: str) -> None:
        body = html_text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        sys.stdout.write(f"[compliance-api] {self.address_string()} - {format % args}\n")
        sys.stdout.flush()

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/health":
            controls = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
            self._send_json(
                200,
                {
                    "status": "ready",
                    "service": "sentinel-compliance",
                    "controls_count": len(controls),
                    "frameworks": ["NIST CSF 2.0", "ISO/IEC 27001:2022"],
                },
            )
            return

        if path == "/audit/latest":
            summary_path = REPORTS_DIR / "compliance_summary.json"
            if not summary_path.exists():
                summary = run_audit(catalog_path=CATALOG_PATH, manual_csv=MANUAL_CSV, out_dir=REPORTS_DIR)
            else:
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
            self._send_json(200, summary)
            return

        if path == "/report":
            report_path = REPORTS_DIR / "compliance_report.html"
            if not report_path.exists():
                run_audit(catalog_path=CATALOG_PATH, manual_csv=MANUAL_CSV, out_dir=REPORTS_DIR)
            self._send_html(200, report_path.read_text(encoding="utf-8"))
            return

        self._send_json(404, {"error": "Not found", "endpoints": ["/health", "/audit/latest", "/audit/run", "/report"]})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/audit/run":
            self._send_json(404, {"error": "Not found"})
            return

        length = int(self.headers.get("Content-Length", "0") or 0)
        opts: Dict[str, Any] = {}
        if length > 0:
            raw = self.rfile.read(length).decode("utf-8", errors="ignore")
            try:
                opts = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return

        try:
            summary = run_audit(
                catalog_path=CATALOG_PATH,
                manual_csv=MANUAL_CSV,
                out_dir=REPORTS_DIR,
                push_es=bool(opts.get("push_es", False)),
            )
            self._send_json(200, summary)
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8002"))
    server = ThreadingHTTPServer((host, port), ComplianceHandler)
    print(f"Sentinel-AI Compliance Service listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Shutting down compliance service...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
