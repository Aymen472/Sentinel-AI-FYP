"""The screen of the lab. It reads the status file and drops requests into a folder; it has no contact with the plant network."""
import http.server
import json
import os
import time
from pathlib import Path

HERE = Path(__file__).parent
STATUS = Path(os.environ.get("LAB_STATE", "/state")) / "status.json"
REQUESTS = Path(os.environ.get("LAB_REQUESTS", "/requests"))
HOSTS = {"127.0.0.1:8095", "localhost:8095"}


def valid(r):
    """Only the three requests that the lab knows, and nothing else in them."""
    if not isinstance(r, dict):
        return None
    if r.get("do") == "run" and isinstance(r.get("name"), str) and r["name"].isidentifier() and len(r["name"]) < 40:
        return {"do": "run", "name": r["name"]}
    if r.get("do") == "approve" and type(r.get("id")) is int:
        return {"do": "approve", "id": r["id"]}
    return {"do": "relearn"} if r.get("do") == "relearn" else None


class Screen(http.server.BaseHTTPRequestHandler):
    def reply(self, code, kind, body):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Host") not in HOSTS:
            return self.reply(403, "text/plain", b"open http://127.0.0.1:8095")
        if self.path == "/":
            return self.reply(200, "text/html; charset=utf-8", (HERE / "screen.html").read_bytes())
        if self.path == "/screen.js":
            return self.reply(200, "text/javascript; charset=utf-8", (HERE / "screen.js").read_bytes())
        if self.path == "/status":
            try:
                return self.reply(200, "application/json", STATUS.read_bytes())
            except OSError:
                return self.reply(503, "application/json", b"{}")
        self.reply(404, "text/plain", b"not found")

    def do_POST(self):
        # A page from another origin cannot send this content type without asking first, and the answer to that question is no.
        size = self.headers.get("Content-Length", "")
        if self.headers.get("Host") not in HOSTS or self.headers.get("Content-Type") != "application/json" or not size.isdigit() or int(size) > 500:
            return self.reply(403, "text/plain", b"refused")
        try:
            r = valid(json.loads(self.rfile.read(int(size))))
        except ValueError:
            r = None
        if r is None or self.path != "/request":
            return self.reply(400, "text/plain", b"unknown request")
        path = REQUESTS / ("%d.part" % time.time_ns())
        path.write_text(json.dumps(r))
        path.rename(path.with_suffix(".json"))
        self.reply(200, "application/json", b"{}")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", 8095), Screen).serve_forever()
