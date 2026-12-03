"""Serve the dashboard and scan files on 127.0.0.1. Read-only, no database."""

from __future__ import annotations

import json
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path


def _collect_reports(paths: list[str]) -> list[dict]:
    files: list[Path] = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            files += sorted(pp.glob("*.json"))
        elif pp.is_file():
            files.append(pp)
    out = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("schema") and "findings" in data:
            data.setdefault("_file", f.name)
            out.append(data)
    return out


class Handler(SimpleHTTPRequestHandler):
    scan_paths: list[str] = []

    def log_message(self, fmt, *args):  # quieter
        pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
        )
        super().end_headers()

    def do_GET(self):
        if self.path.split("?")[0] == "/api/scans":
            body = json.dumps(_collect_reports(self.scan_paths)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        # single-page app: unknown routes fall back to index.html
        target = Path(self.translate_path(self.path))
        if not target.exists():
            self.path = "/index.html"
        super().do_GET()


def web_root() -> str:
    return str(resources.files("qdaycheck").joinpath("web_dist"))


def serve(scan_paths: list[str], host: str = "127.0.0.1", port: int = 8765) -> None:
    root = web_root()
    if not os.path.exists(os.path.join(root, "index.html")):
        raise SystemExit("Dashboard build not found. Run `npm run build` in web/ first.")
    Handler.scan_paths = scan_paths
    httpd = ThreadingHTTPServer((host, port), partial(Handler, directory=root))
    print(f"qdaycheck dashboard on http://{host}:{port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
