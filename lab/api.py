"""Dependency-light JSON API for local demonstrations."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .db import Database
from .auth import actor_from_headers
from .policy import AuthorizationError
from .workflows import LabService


class Handler(BaseHTTPRequestHandler):
    service: LabService

    def _send(self, status: int, payload: object) -> None:
        body = json.dumps(payload, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send(200, {"status": "ok", "service": "lab-control-plane"})
            return
        if parsed.path.startswith("/v1/traces/"):
            correlation_id = parsed.path.rsplit("/", 1)[-1]
            self._send(200, self.service.trace(correlation_id))
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            body = self._body()
            parsed = urlparse(self.path)
            if parsed.path == "/v1/seed":
                self._send(200, self.service.seed())
                return
            actor = actor_from_headers(self.service, self.headers)
            if parsed.path == "/v1/events":
                self._send(202, self.service.ingest_event(body, actor))
                return
            if parsed.path.startswith("/v1/scenarios/"):
                name = parsed.path.rsplit("/", 1)[-1]
                if name == "joiner-mover-leaver":
                    self._send(200, self.service.run_joiner_mover_leaver())
                elif name == "suspicious-endpoint":
                    self._send(200, self.service.run_suspicious_endpoint())
                elif name == "vulnerability":
                    self._send(200, self.service.run_vulnerability())
                else:
                    self._send(404, {"error": "unknown scenario"})
                return
            self._send(404, {"error": "not found"})
        except AuthorizationError as exc:
            self._send(403, {"error": str(exc)})
        except (KeyError, ValueError) as exc:
            self._send(400, {"error": str(exc)})
        except Exception as exc:  # keep the demo API from emitting HTML errors
            self._send(500, {"error": str(exc)})

    def log_message(self, format: str, *args: object) -> None:
        return


def serve(host: str, port: int, database: str | None = None) -> None:
    Handler.service = LabService(Database(database))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"lab-control-plane listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
