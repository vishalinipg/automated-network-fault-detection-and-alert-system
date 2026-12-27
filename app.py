"""Automated Network Fault Detection and Alert System server for Cisco Packet Tracer.

Features:
- Zero external dependencies (Python 3.11 standard library only)
- Web NOC dashboard served at http://127.0.0.1:8000
- REST API for topology health, fault analysis, scenario injection, incidents, and syslog
- Optional live UDP Syslog listener on 0.0.0.0:5140
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import socketserver
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from detector.database import FaultDatabase
from detector.engine import FaultDetectionEngine
from detector.scenarios import SCENARIOS, list_scenarios
from detector.topology import get_topology


ROOT_DIR = Path(__file__).resolve().parent
STATIC_DIR = ROOT_DIR / "static"
BASELINE_DIR = ROOT_DIR / "packet_tracer" / "configs"
DB_PATH = ROOT_DIR / "data" / "faults.db"


class AppContext:
    def __init__(self, syslog_port: int = 5140) -> None:
        self.db = FaultDatabase(DB_PATH)
        self.engine = FaultDetectionEngine(BASELINE_DIR, self.db)
        self.syslog_port = syslog_port
        self.syslog_running = False


def make_syslog_handler(ctx: AppContext):
    class SyslogUDPHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            raw = self.request[0].decode("utf-8", errors="replace").strip()
            if raw:
                ctx.engine.ingest_syslog(self.client_address[0], raw)

    return SyslogUDPHandler


def make_http_handler(ctx: AppContext):
    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Keep console output clean
            return

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

        def _serve_static(self, rel_path: str) -> None:
            if rel_path in ("", "/"):
                rel_path = "index.html"
            target = (STATIC_DIR / rel_path.lstrip("/")).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "File not found")
                return
            content_type, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{content_type or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/status":
                open_inc = ctx.db.list_incidents(status="open", limit=200)
                score = ctx.engine.compute_health_score(open_inc)
                sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
                for inc in open_inc:
                    sev = inc.get("severity", "medium")
                    if sev in sev_counts:
                        sev_counts[sev] += 1
                self._send_json({
                    "health_score": score,
                    "open_incidents": len(open_inc),
                    "severity_counts": sev_counts,
                    "baselines_loaded": sorted(ctx.engine.baselines.keys()),
                    "syslog_udp_port": ctx.syslog_port if ctx.syslog_running else None,
                    "recent_scans": ctx.db.list_scans(limit=10),
                })
                return

            if path == "/api/topology":
                open_inc = ctx.db.list_incidents(status="open", limit=200)
                self._send_json(get_topology(open_inc))
                return

            if path == "/api/scenarios":
                self._send_json({"scenarios": list_scenarios()})
                return

            if path == "/api/incidents":
                status = qs.get("status", [None])[0]
                self._send_json({"incidents": ctx.db.list_incidents(status=status, limit=100)})
                return

            if path == "/api/syslog":
                self._send_json({"events": ctx.db.list_syslog(limit=60)})
                return

            if path == "/api/baselines":
                files = {}
                for cfg in sorted(BASELINE_DIR.glob("*.cfg")):
                    files[cfg.stem] = cfg.read_text(encoding="utf-8", errors="replace")
                self._send_json({"baselines": files})
                return

            if path.startswith("/api/"):
                self._send_json({"error": "Unknown API endpoint"}, status=HTTPStatus.NOT_FOUND)
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json()
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON body"}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/analyze":
                raw_text = str(body.get("text", "")).strip()
                if not raw_text:
                    self._send_json({"error": "Field 'text' is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                baseline_device = body.get("baseline_device") or None
                source = str(body.get("source") or "packet-tracer-paste")
                result = ctx.engine.analyze_text(raw_text, source=source, baseline_device=baseline_device, persist=True)
                self._send_json(result)
                return

            if path == "/api/scenarios/inject":
                scenario_id = str(body.get("id", ""))
                scenario = SCENARIOS.get(scenario_id)
                if not scenario:
                    self._send_json({"error": f"Unknown scenario '{scenario_id}'"}, status=HTTPStatus.NOT_FOUND)
                    return
                result = ctx.engine.analyze_text(
                    scenario["payload"],
                    source=f"scenario:{scenario_id}",
                    baseline_device=scenario.get("baseline_device"),
                    persist=True,
                )
                result["scenario"] = {
                    "id": scenario["id"],
                    "title": scenario["title"],
                    "week": scenario["week"],
                    "ticket": scenario["ticket"],
                }
                self._send_json(result)
                return

            if path == "/api/syslog/ingest":
                raw_line = str(body.get("message", "")).strip()
                source_ip = str(body.get("source_ip") or "10.10.50.1")
                if not raw_line:
                    self._send_json({"error": "Field 'message' is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                out = ctx.engine.ingest_syslog(source_ip, raw_line)
                self._send_json(out)
                return

            if path == "/api/incidents/resolve-all":
                count = ctx.db.resolve_all_open()
                self._send_json({"resolved_count": count})
                return

            if path.startswith("/api/incidents/") and path.endswith("/resolve"):
                parts = path.strip("/").split("/")
                try:
                    inc_id = int(parts[2])
                except (IndexError, ValueError):
                    self._send_json({"error": "Invalid incident id"}, status=HTTPStatus.BAD_REQUEST)
                    return
                ok = ctx.db.resolve_incident(inc_id)
                if not ok:
                    self._send_json({"error": "Incident not found"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"resolved": True, "id": inc_id})
                return

            self._send_json({"error": "Unknown API endpoint"}, status=HTTPStatus.NOT_FOUND)

    return DashboardHandler


def start_syslog_listener(ctx: AppContext) -> socketserver.ThreadingUDPServer | None:
    try:
        server = socketserver.ThreadingUDPServer(("0.0.0.0", ctx.syslog_port), make_syslog_handler(ctx))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        ctx.syslog_running = True
        return server
    except OSError as exc:
        print(f"[WARN] Could not bind UDP syslog port {ctx.syslog_port}: {exc}")
        return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Automated Network Fault Detection and Alert System")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port (default: 8000)")
    parser.add_argument("--syslog-port", type=int, default=5140, help="UDP syslog receiver port (default: 5140)")
    parser.add_argument("--no-syslog", action="store_true", help="Disable UDP syslog listener")
    args = parser.parse_args()

    ctx = AppContext(syslog_port=args.syslog_port)
    syslog_server = None if args.no_syslog else start_syslog_listener(ctx)

    http_server = ThreadingHTTPServer((args.host, args.port), make_http_handler(ctx))
    print("=" * 64)
    print(" Automated Network Fault Detection and Alert System")
    print(f" Web Dashboard : http://{args.host}:{args.port}")
    if syslog_server:
        print(f" Syslog UDP    : udp://0.0.0.0:{args.syslog_port}")
    print(f" Baselines     : {', '.join(sorted(ctx.engine.baselines.keys()))}")
    print(f" Database      : {DB_PATH}")
    print(" Press Ctrl+C to stop.")
    print("=" * 64)

    try:
        http_server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        http_server.server_close()
        if syslog_server:
            syslog_server.shutdown()
            syslog_server.server_close()


if __name__ == "__main__":
    main()
