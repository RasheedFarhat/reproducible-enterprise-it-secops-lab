"""Dependency-light JSON API for local demonstrations."""

from __future__ import annotations

import json
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlparse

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
        if parsed.path == "/v1/metrics":
            self._send(200, self.service.metrics())
            return
        if parsed.path == "/v1/cases":
            rows = self.service.db.query_all(
                "SELECT correlation_id, MAX(created_at) AS last_seen, COUNT(*) AS audit_records FROM audit_events GROUP BY correlation_id ORDER BY last_seen DESC"
            )
            self._send(200, {"cases": rows})
            return
        if parsed.path.startswith("/v1/traces/"):
            correlation_id = parsed.path.rsplit("/", 1)[-1]
            self._send(200, self.service.trace(correlation_id))
            return
        if parsed.path.startswith("/v1/changes/"):
            change_id = parsed.path.rsplit("/", 1)[-1]
            row = self.service.db.query_one("SELECT * FROM changes WHERE id = ?", (change_id,))
            self._send(200 if row else 404, row or {"error": "change not found"})
            return
        if parsed.path.startswith("/cases/"):
            correlation_id = parsed.path.removeprefix("/cases/")
            self._send_html(200, render_case(self.service, correlation_id))
            return
        if parsed.path == "/" or parsed.path == "/cases":
            self._send_html(200, render_index(self.service))
            return
        self._send(404, {"error": "not found"})

    def _send_html(self, status: int, body: str) -> None:
        encoded = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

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
            if parsed.path == "/v1/worker":
                self._send(200, self.service.process_pending_events(int(body.get("limit", 25))))
                return
            if parsed.path == "/v1/changes":
                change_id = self.service.create_change(
                    change_type=str(body.get("change_type", "containment")), title=str(body.get("title", "Untitled change")),
                    requester=actor, target_id=body.get("target_id"), risk=str(body.get("risk", "medium")),
                    idempotency_key=str(body.get("idempotency_key") or body.get("title")),
                    correlation_id=str(body.get("correlation_id") or f"change-{body.get('idempotency_key') or body.get('title')}"),
                )
                self._send(201, {"change_id": change_id})
                return
            if parsed.path.startswith("/v1/changes/") and parsed.path.endswith("/approve"):
                change_id = parsed.path.split("/")[3]
                self.service.approve_change(change_id, actor, str(body.get("reason", "approved by policy")))
                self._send(200, {"change_id": change_id, "status": "approved"})
                return
            if parsed.path.startswith("/v1/changes/") and parsed.path.endswith("/execute"):
                change_id = parsed.path.split("/")[3]
                action_id = self.service.execute_containment(change_id, actor)
                self._send(200, {"change_id": change_id, "action_id": action_id, "status": "executed"})
                return
            if parsed.path.startswith("/v1/users/") and parsed.path.endswith("/roles"):
                user_id = parsed.path.split("/")[3]
                roles = body.get("roles")
                if not isinstance(roles, list):
                    raise ValueError("roles must be a JSON array")
                self.service.assign_roles(user_id, [str(role) for role in roles], actor)
                self._send(200, {"user_id": user_id, "roles": roles})
                return
            if parsed.path == "/v1/access-reviews":
                review_id = self.service.create_access_review(str(body.get("name", "access-review")), actor, due_at=body.get("due_at"))
                self._send(201, {"review_id": review_id})
                return
            if parsed.path == "/v1/break-glass":
                session_id = self.service.request_break_glass(actor, str(body.get("reason", "unspecified")), ttl_minutes=int(body.get("ttl_minutes", 30)))
                self._send(201, {"session_id": session_id, "status": "pending"})
                return
            if parsed.path.startswith("/v1/break-glass/") and parsed.path.endswith("/approve"):
                session_id = parsed.path.split("/")[3]
                self.service.approve_break_glass(session_id, actor)
                self._send(200, {"session_id": session_id, "status": "active"})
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


PALETTE = """
:root { --ink:#101827; --panel:#172235; --panel2:#1d2b43; --mint:#8ef1d0; --coral:#ff8068; --sand:#f3efe7; --muted:#a6b3c5; --line:#31435e; }
* { box-sizing:border-box; }
body { margin:0; background:var(--ink); color:var(--sand); font-family:"Avenir Next", Inter, ui-sans-serif, system-ui, sans-serif; line-height:1.5; }
a { color:var(--mint); text-decoration:none; } a:hover { text-decoration:underline; }
.shell { max-width:1180px; margin:0 auto; padding:34px 24px 64px; }
.mast { display:flex; justify-content:space-between; gap:24px; align-items:flex-end; padding-bottom:24px; border-bottom:1px solid var(--line); }
.eyebrow { color:var(--mint); font:600 11px/1.2 ui-monospace, SFMono-Regular, monospace; letter-spacing:.14em; text-transform:uppercase; }
h1 { font-size:clamp(30px,5vw,58px); line-height:1; letter-spacing:-.055em; margin:12px 0 10px; max-width:760px; }
h2 { font-size:20px; margin:0 0 12px; letter-spacing:-.02em; } p { color:var(--muted); }
.lede { max-width:660px; font-size:17px; margin:0; }
.stamp { color:var(--muted); font:12px ui-monospace, SFMono-Regular, monospace; text-align:right; }
.grid { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:24px 0; }
.metric,.card { background:var(--panel); border:1px solid var(--line); border-radius:14px; }
.metric { padding:17px; } .metric strong { display:block; color:var(--mint); font:700 28px ui-monospace, SFMono-Regular, monospace; } .metric span { color:var(--muted); font-size:12px; }
.section { margin-top:30px; } .card { padding:20px; } .card + .card { margin-top:12px; }
.case-list { display:grid; gap:10px; } .case { display:flex; justify-content:space-between; gap:18px; align-items:center; padding:14px 16px; background:var(--panel); border:1px solid var(--line); border-radius:12px; }
.case:hover { border-color:var(--mint); } .case-id { font:14px ui-monospace, SFMono-Regular, monospace; color:var(--sand); } .case-meta { color:var(--muted); font-size:12px; }
.timeline { position:relative; margin-top:20px; padding-left:24px; } .timeline:before { content:""; position:absolute; left:6px; top:10px; bottom:10px; width:1px; background:var(--line); }
.event { position:relative; padding:0 0 22px 22px; } .event:before { content:""; position:absolute; left:-22px; top:5px; width:11px; height:11px; background:var(--mint); border-radius:50%; box-shadow:0 0 0 4px var(--ink); }
.event.risk:before { background:var(--coral); } .event h3 { font-size:15px; margin:0 0 3px; } .event time { color:var(--muted); font:11px ui-monospace, SFMono-Regular, monospace; }
.tag { display:inline-block; margin-left:8px; padding:2px 7px; border:1px solid var(--line); border-radius:999px; color:var(--mint); font:10px ui-monospace, SFMono-Regular, monospace; text-transform:uppercase; }
pre { overflow:auto; background:#0c1320; border:1px solid var(--line); padding:14px; border-radius:10px; color:#d7e0ed; font:12px/1.55 ui-monospace, SFMono-Regular, monospace; }
.two { display:grid; grid-template-columns:1fr 1fr; gap:12px; } .footer { margin-top:40px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:18px; }
@media (max-width:720px) { .mast,.case { display:block; } .stamp { text-align:left; margin-top:16px; } .grid { grid-template-columns:repeat(2,1fr); } .two { grid-template-columns:1fr; } }
"""


def _json(value: object) -> object:
    try:
        return json.loads(value) if isinstance(value, str) else value
    except json.JSONDecodeError:
        return value


def _layout(title: str, content: str) -> str:
    return f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{escape(title)} · Meridian Lab</title><style>{PALETTE}</style></head><body>{content}</body></html>"


def render_index(service: LabService) -> str:
    metrics = service.metrics()
    cases = service.db.query_all("SELECT correlation_id, MAX(created_at) AS last_seen, COUNT(*) AS records FROM audit_events GROUP BY correlation_id ORDER BY last_seen DESC LIMIT 20")
    metric_html = "".join(f"<div class='metric'><strong>{escape(str(metrics[key]))}</strong><span>{escape(label)}</span></div>" for key, label in [("events", "events received"), ("tickets", "tickets created"), ("policy_denials", "policy denials"), ("verified_evidence", "verified evidence")])
    cases_html = "".join(f"<a class='case' href='/cases/{quote(row['correlation_id'])}'><span class='case-id'>{escape(row['correlation_id'])}</span><span class='case-meta'>{escape(str(row['records']))} records · {escape(str(row['last_seen']))}</span></a>" for row in cases) or "<p>No cases yet. Run <code>make seed</code> and a scenario.</p>"
    content = f"""<main class='shell'><header class='mast'><div><div class='eyebrow'>Meridian Harbor / control plane</div><h1>The case is the product.</h1><p class='lede'>A compact, auditable view across identity, endpoint state, security operations, change approval, and evidence.</p></div><div class='stamp'>synthetic lab<br>non-production</div></header><section class='grid'>{metric_html}</section><section class='section'><div class='eyebrow'>Evidence desk</div><h2>Recent cases</h2><div class='case-list'>{cases_html}</div></section><footer class='footer'>Offline-first. PostgreSQL canonical state. Wazuh and scanner profiles remain optional.</footer></main>"""
    return _layout("Evidence desk", content)


def render_case(service: LabService, correlation_id: str) -> str:
    trace = service.trace(correlation_id)
    metrics = service.metrics()
    events = trace["events"]
    timeline = []
    for row in events:
        timeline.append((row.get("created_at", ""), "event", row.get("status", "received"), row.get("source", "source"), row))
    for row in trace["audit"]:
        timeline.append((row.get("created_at", ""), "audit", row.get("outcome", "recorded"), row.get("action", "audit"), row))
    for row in trace["evidence"]:
        timeline.append((row.get("created_at", ""), "evidence", row.get("status", "captured"), row.get("kind", "evidence"), row))
    timeline.sort(key=lambda item: (item[0], item[1]))
    timeline_html = "".join(
        f"<article class='event {'risk' if item[2] in {'denied','failed','rejected','stale'} else ''}'><time>{escape(str(item[0]))}</time><h3>{escape(str(item[3]))}<span class='tag'>{escape(str(item[2]))}</span></h3><pre>{escape(json.dumps(_json(item[4]), indent=2, sort_keys=True, default=str))}</pre></article>"
        for item in timeline
    ) or "<p>No trace records found for this correlation ID.</p>"
    content = f"""<main class='shell'><header class='mast'><div><div class='eyebrow'><a href='/'>← evidence desk</a> / case timeline</div><h1>{escape(correlation_id)}</h1><p class='lede'>A chronological, inspectable chain from source event to operational outcome.</p></div><div class='stamp'>audit chain: {escape(str(metrics['audit_chain']))}<br>policy denials: {escape(str(metrics['policy_denials']))}</div></header><section class='two section'><div class='card'><h2>Objects</h2><p>Events <strong>{len(trace['events'])}</strong> · Alerts <strong>{len(trace['alerts'])}</strong> · Tickets <strong>{len(trace['tickets'])}</strong> · Changes <strong>{len(trace['changes'])}</strong></p></div><div class='card'><h2>Closure evidence</h2><p>{len([row for row in trace['evidence'] if row.get('status') == 'verified'])} verified · {len([row for row in trace['evidence'] if row.get('status') in {'stale','rejected'}])} rejected or stale</p></div></section><section class='section'><div class='eyebrow'>Trace / immutable presentation</div><div class='timeline'>{timeline_html}</div></section><footer class='footer'>This interface reports synthetic lab state; it is not a production incident console.</footer></main>"""
    return _layout(f"Case {correlation_id}", content)
