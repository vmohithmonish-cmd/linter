#!/usr/bin/env python3
"""esp-sec-lint Web Server & API.

Standard library only HTTP server providing a modern cybersecurity web interface
for scanning, auto-fixing, rule exploration, and report generation.
"""
from __future__ import annotations

import difflib
import json
import os
import sys
import urllib.parse
from http.server import HTTPServer, SimpleHTTPRequestHandler

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from linter import __version__, report
from linter.fixer import fix_text
from linter.rules import META
from linter.scanner import collect_files, read_file, scan, scan_sources, scan_text
from linter.scoring import compute_score, grade


def get_samples_catalog() -> dict:
    """Collect all bundled vulnerable and clean sample sketches with contents."""
    catalog = {"vulnerable": [], "clean": []}
    vuln_dir = os.path.join(ROOT, "samples", "vulnerable")
    clean_dir = os.path.join(ROOT, "samples", "clean")

    for group, d in [("vulnerable", vuln_dir), ("clean", clean_dir)]:
        if os.path.isdir(d):
            for fname in sorted(os.listdir(d)):
                if fname.endswith(".ino"):
                    fpath = os.path.join(d, fname)
                    content = read_file(fpath)
                    catalog[group].append({
                        "name": fname,
                        "path": os.path.relpath(fpath, ROOT).replace("\\", "/"),
                        "group": group,
                        "content": content,
                        "lines": len(content.splitlines()),
                    })
    return catalog


def get_rules_catalog() -> list[dict]:
    """Return metadata for all 12 wireless security rule classes."""
    out = []
    for rid, m in sorted(META.items()):
        out.append({
            "rule_id": rid,
            "title": m.get("title", ""),
            "severity": m.get("severity", ""),
            "challenge": m.get("challenge", ""),
            "explanation": m.get("explanation", ""),
            "fix": m.get("fix", ""),
        })
    return out


class LinterWebHandler(SimpleHTTPRequestHandler):
    """HTTP handler with REST API and static UI serving."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=os.path.join(ROOT, "web"), **kwargs)

    def log_message(self, format, *args):
        # Concise logging
        sys.stderr.write(f"[{self.log_date_time_string()}] {format % args}\n")

    def send_json(self, data: dict | list, status: int = 200):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/samples":
            self.send_json(get_samples_catalog())
            return
        elif path == "/api/rules":
            self.send_json(get_rules_catalog())
            return
        elif path == "/api/version":
            self.send_json({"version": __version__, "title": "esp-sec-lint"})
            return

        # Default static file serving from web/
        if path == "/" or path == "":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else "{}"
        try:
            req = json.loads(body)
        except Exception as e:
            self.send_json({"error": f"Invalid JSON body: {e}"}, status=400)
            return

        if path == "/api/scan":
            self.handle_scan(req)
        elif path == "/api/fix":
            self.handle_fix(req)
        elif path == "/api/report":
            self.handle_report(req)
        else:
            self.send_json({"error": f"Unknown endpoint: {path}"}, status=404)

    def handle_scan(self, req: dict):
        files_data = req.get("files", [])
        scan_path = req.get("path")
        ignore = req.get("ignore", [])
        if isinstance(ignore, str):
            ignore = [x.strip() for x in ignore.split(",") if x.strip()]

        if scan_path and not files_data:
            target = os.path.join(ROOT, scan_path) if not os.path.isabs(scan_path) else scan_path
            if not os.path.exists(target):
                self.send_json({"error": f"Path not found: {scan_path}"}, status=404)
                return
            res = scan(target, ignore=ignore)
        else:
            items = []
            for item in files_data:
                p = item.get("path", "sketch.ino")
                c = item.get("content", "")
                items.append((p, c))
            res = scan_sources(items, ignore=ignore)

        self.send_json({
            "score": res.score,
            "grade": res.grade,
            "counts": res.counts(),
            "files": res.files,
            "per_file": res.per_file(),
            "findings": [f.to_dict() for f in res.findings],
        })

    def handle_fix(self, req: dict):
        file_path = req.get("path", "sketch.ino")
        content = req.get("content", "")
        ignore = req.get("ignore", [])

        # Scan original
        res_before = scan_sources([(file_path, content)], ignore=ignore)
        fixed_content, applied_findings = fix_text(content, res_before.findings)

        # Scan fixed
        res_after = scan_sources([(file_path, fixed_content)], ignore=ignore)

        # Generate diff
        orig_lines = content.splitlines()
        fixed_lines = fixed_content.splitlines()
        diff_lines = list(difflib.unified_diff(
            orig_lines,
            fixed_lines,
            fromfile=f"a/{os.path.basename(file_path)}",
            tofile=f"b/{os.path.basename(file_path)}",
            lineterm="",
        ))
        diff_text = "\n".join(diff_lines)

        self.send_json({
            "original_content": content,
            "fixed_content": fixed_content,
            "fixes_applied": len(applied_findings),
            "applied_findings": [f.to_dict() for f in applied_findings],
            "score_before": res_before.score,
            "grade_before": res_before.grade,
            "score_after": res_after.score,
            "grade_after": res_after.grade,
            "findings_count_before": len(res_before.findings),
            "findings_count_after": len(res_after.findings),
            "diff": diff_text,
        })

    def handle_report(self, req: dict):
        fmt = req.get("format", "html").lower()
        files_data = req.get("files", [])
        ignore = req.get("ignore", [])

        items = []
        for item in files_data:
            items.append((item.get("path", "sketch.ino"), item.get("content", "")))
        res = scan_sources(items, ignore=ignore)

        if fmt == "html":
            html_text = report.to_html(res)
            body = html_text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", 'inline; filename="esp-sec-lint-report.html"')
            self.end_headers()
            self.wfile.write(body)
        elif fmt == "sarif":
            sarif_text = report.to_sarif(res)
            body = sarif_text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/sarif+json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", 'attachment; filename="esp-sec-lint.sarif"')
            self.end_headers()
            self.wfile.write(body)
        else:
            json_text = report.to_json(res)
            body = json_text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", 'attachment; filename="esp-sec-lint-report.json"')
            self.end_headers()
            self.wfile.write(body)


def run_server(port: int = 8080):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    server_address = ("127.0.0.1", port)
    httpd = HTTPServer(server_address, LinterWebHandler)
    url = f"http://localhost:{port}"
    print("\n========================================================")
    print(f"  esp-sec-lint Web Dashboard v{__version__}")
    print("  Embedded Wireless Security Linter & Auto-Fixer")
    print("========================================================")
    print(f"  Running locally at: {url}")
    print("  Press Ctrl+C to stop the server\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping web server...")
        httpd.server_close()


if __name__ == "__main__":
    port = 8080
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        port = int(sys.argv[1])
    run_server(port)
