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
:root {
  --canvas:#0a1119; --shell:#0f1924; --surface:#142331; --surface-raised:#192b3b;
  --surface-soft:#10202d; --line:#294052; --line-bright:#466176; --ink:#f4efe5;
  --muted:#9aabba; --muted-dark:#718394; --mint:#9cf0cd; --mint-strong:#55d1a6;
  --amber:#f2be72; --red:#fa8d7b; --blue:#91b8ed; --shadow:0 18px 50px rgba(0,0,0,.22);
  --display:"Arial Narrow", "Avenir Next Condensed", "Helvetica Neue", sans-serif;
  --body:"Avenir Next", "Segoe UI", ui-sans-serif, system-ui, sans-serif;
  --mono:"SFMono-Regular", "Roboto Mono", "Cascadia Code", ui-monospace, monospace;
}
* { box-sizing:border-box; }
html { background:var(--canvas); scroll-behavior:smooth; }
body { margin:0; min-width:320px; background:
  radial-gradient(circle at 84% -10%, rgba(85,209,166,.10), transparent 33rem),
  linear-gradient(90deg, rgba(255,255,255,.018) 1px, transparent 1px),
  linear-gradient(rgba(255,255,255,.014) 1px, transparent 1px), var(--canvas);
  background-size:auto, 48px 48px, 48px 48px; color:var(--ink); font-family:var(--body); line-height:1.5;
}
body, a, button, summary { -webkit-font-smoothing:antialiased; }
a { color:var(--mint); text-decoration:none; }
a:hover { color:#c4ffe8; }
a:focus-visible, button:focus-visible, summary:focus-visible { outline:3px solid var(--amber); outline-offset:4px; border-radius:4px; }
.skip-link { position:fixed; left:18px; top:12px; z-index:10; transform:translateY(-160%); padding:10px 14px; border:1px solid var(--amber); border-radius:6px; background:var(--surface-raised); color:var(--ink); font:700 12px var(--mono); }
.skip-link:focus { transform:translateY(0); }
.topbar { display:flex; align-items:center; justify-content:space-between; gap:24px; min-height:72px; padding:0 34px; border-bottom:1px solid var(--line); background:rgba(10,17,25,.82); }
.brand { display:flex; align-items:center; gap:12px; color:var(--ink); font:700 14px var(--display); letter-spacing:.04em; }
.brand:hover { color:var(--ink); text-decoration:none; }
.brand-symbol { display:grid; place-items:center; width:30px; height:30px; border:1px solid var(--mint-strong); color:var(--mint); font:700 12px var(--mono); transform:rotate(45deg); }
.brand-symbol span { transform:rotate(-45deg); }
.brand-sub { color:var(--muted-dark); font:10px var(--mono); letter-spacing:.12em; text-transform:uppercase; }
.topbar-meta { display:flex; align-items:center; gap:22px; color:var(--muted); font:11px var(--mono); }
.topbar-status { display:flex; align-items:center; gap:8px; color:var(--mint); }
.status-dot { width:7px; height:7px; border-radius:50%; background:var(--mint-strong); box-shadow:0 0 0 4px rgba(85,209,166,.12); }
.topbar-link { color:var(--muted); }
.topbar-link:hover { color:var(--ink); }
.workspace { display:grid; grid-template-columns:206px minmax(0,1fr); max-width:1500px; margin:0 auto; }
.rail { min-height:calc(100vh - 72px); padding:34px 18px; border-right:1px solid var(--line); }
.rail-kicker, .section-kicker, .hero-kicker { color:var(--mint); font:700 10px/1.2 var(--mono); letter-spacing:.16em; text-transform:uppercase; }
.rail-kicker { padding:0 12px 12px; color:var(--muted-dark); }
.rail-nav { display:grid; gap:4px; }
.nav-item { display:grid; grid-template-columns:28px 1fr; align-items:center; gap:8px; padding:11px 12px; border-left:2px solid transparent; color:var(--muted); font-size:13px; }
.nav-item:hover { background:rgba(255,255,255,.03); color:var(--ink); text-decoration:none; }
.nav-item[aria-current="page"] { border-left-color:var(--mint-strong); background:rgba(85,209,166,.08); color:var(--ink); }
.nav-index { color:var(--muted-dark); font:10px var(--mono); }
.nav-item[aria-current="page"] .nav-index { color:var(--mint); }
.rail-contract { margin-top:56px; padding:15px 12px; border-top:1px solid var(--line); }
.rail-contract strong { display:block; margin:8px 0 4px; font:600 15px var(--display); }
.rail-contract p { margin:0; color:var(--muted-dark); font-size:11px; }
.content { min-width:0; padding:58px clamp(24px,5vw,74px) 80px; }
.hero { display:grid; grid-template-columns:minmax(0,1fr) 250px; gap:42px; align-items:end; padding-bottom:40px; border-bottom:1px solid var(--line); }
.hero h1 { max-width:760px; margin:15px 0 16px; font:700 clamp(48px,7vw,92px)/.88 var(--display); letter-spacing:-.065em; }
.hero h1 em { color:var(--mint); font-style:normal; }
.lede { max-width:650px; margin:0; color:var(--muted); font-size:16px; }
.hero-readout { padding:18px; border:1px solid var(--line); border-top:2px solid var(--mint-strong); background:linear-gradient(145deg, rgba(25,43,59,.9), rgba(15,25,36,.92)); box-shadow:var(--shadow); }
.readout-top { display:flex; justify-content:space-between; color:var(--muted-dark); font:10px var(--mono); letter-spacing:.1em; text-transform:uppercase; }
.readout-signal { display:flex; align-items:center; gap:12px; margin:25px 0 18px; color:var(--mint); font:700 19px var(--display); }
.readout-signal .status-dot { width:10px; height:10px; }
.readout-line { display:flex; justify-content:space-between; padding-top:12px; border-top:1px solid var(--line); color:var(--muted); font:11px var(--mono); }
.readout-line strong { color:var(--ink); font-weight:500; }
.metric-grid { display:grid; grid-template-columns:repeat(4, minmax(0,1fr)); gap:10px; margin:25px 0 38px; }
.metric-card { position:relative; min-height:126px; padding:17px; border:1px solid var(--line); background:var(--surface); overflow:hidden; }
.metric-card::after { content:""; position:absolute; right:0; bottom:0; width:36%; height:3px; background:var(--metric-color,var(--mint-strong)); }
.metric-card:nth-child(2) { --metric-color:var(--blue); } .metric-card:nth-child(3) { --metric-color:var(--amber); } .metric-card:nth-child(4) { --metric-color:var(--mint-strong); }
.metric-label { display:block; color:var(--muted); font:11px var(--mono); letter-spacing:.03em; }
.metric-value { display:block; margin:19px 0 10px; color:var(--ink); font:700 33px/.9 var(--mono); letter-spacing:-.08em; }
.metric-foot { color:var(--muted-dark); font-size:11px; }
.section-block { margin-top:44px; }
.section-heading { display:flex; justify-content:space-between; align-items:end; gap:18px; margin-bottom:16px; }
.section-heading h2 { margin:7px 0 0; font:700 28px/.95 var(--display); letter-spacing:-.04em; }
.section-heading p { margin:7px 0 0; color:var(--muted); font-size:13px; }
.quiet-link { color:var(--muted); font:11px var(--mono); }
.quiet-link:hover { color:var(--mint); }
.signal-panel, .panel { border:1px solid var(--line); background:rgba(20,35,49,.88); }
.signal-panel { padding:22px 24px 25px; }
.signal-header { display:flex; justify-content:space-between; align-items:start; gap:20px; }
.signal-header h2 { margin:7px 0 0; font:700 24px var(--display); letter-spacing:-.03em; }
.signal-header p { max-width:410px; margin:7px 0 0; color:var(--muted); font-size:12px; }
.signal-rail { display:grid; grid-template-columns:repeat(5,1fr); gap:0; margin-top:30px; }
.signal-step { position:relative; min-width:0; padding-right:22px; }
.signal-step:not(:last-child)::after { content:""; position:absolute; top:12px; left:27px; right:11px; height:1px; background:var(--line-bright); }
.signal-step-head { position:relative; z-index:1; display:flex; align-items:center; gap:9px; }
.signal-node { width:25px; height:25px; border:1px solid var(--line-bright); border-radius:50%; background:var(--surface); }
.signal-step.live .signal-node { border-color:var(--mint-strong); background:var(--mint-strong); box-shadow:0 0 0 5px rgba(85,209,166,.12); }
.signal-step.gate .signal-node { border-color:var(--amber); background:var(--amber); box-shadow:0 0 0 5px rgba(242,190,114,.10); }
.signal-step-label { display:block; margin-top:10px; color:var(--ink); font:600 13px var(--display); }
.signal-step-meta { display:block; margin-top:3px; color:var(--muted-dark); font:10px var(--mono); }
.split-grid { display:grid; grid-template-columns:minmax(0,1.35fr) minmax(260px,.65fr); gap:14px; align-items:start; }
.case-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; }
.case-card { display:grid; grid-template-columns:4px minmax(0,1fr) auto; gap:15px; align-items:stretch; min-height:119px; padding:17px 17px 16px 0; border:1px solid var(--line); background:var(--surface); transition:background .18s ease, border-color .18s ease, transform .18s ease; }
.case-card:hover { border-color:var(--line-bright); background:var(--surface-raised); transform:translateY(-2px); text-decoration:none; }
.case-card-bar { background:var(--mint-strong); }
.case-card.risk .case-card-bar { background:var(--amber); }
.case-card-main { min-width:0; }
.case-card-kicker { color:var(--muted-dark); font:10px var(--mono); letter-spacing:.08em; text-transform:uppercase; }
.case-card h3 { margin:8px 0 8px; overflow:hidden; color:var(--ink); font:600 19px/1 var(--display); text-overflow:ellipsis; white-space:nowrap; }
.case-card-meta { display:flex; flex-wrap:wrap; gap:8px 14px; color:var(--muted); font:10px var(--mono); }
.case-card-status { align-self:start; padding:5px 7px; border:1px solid rgba(156,240,205,.32); color:var(--mint); font:10px var(--mono); letter-spacing:.06em; text-transform:uppercase; }
.case-card.risk .case-card-status { border-color:rgba(242,190,114,.42); color:var(--amber); }
.empty-case { grid-column:1/-1; padding:28px; border:1px dashed var(--line-bright); color:var(--muted); }
.side-panel { padding:20px; }
.side-panel h3 { margin:7px 0 18px; font:700 22px var(--display); letter-spacing:-.04em; }
.readout-list { display:grid; gap:0; margin:0; }
.readout-item { display:flex; justify-content:space-between; gap:18px; padding:12px 0; border-top:1px solid var(--line); color:var(--muted); font-size:12px; }
.readout-item strong { color:var(--ink); font:500 11px var(--mono); text-align:right; }
.readout-item strong.good { color:var(--mint); } .readout-item strong.warn { color:var(--amber); }
.footer { display:flex; justify-content:space-between; gap:20px; margin-top:55px; padding-top:17px; border-top:1px solid var(--line); color:var(--muted-dark); font:10px var(--mono); }
.footer a { color:var(--muted); }
.case-hero { padding-bottom:34px; border-bottom:1px solid var(--line); }
.back-link { display:inline-flex; align-items:center; gap:8px; margin-bottom:30px; color:var(--muted); font:11px var(--mono); }
.back-link:hover { color:var(--mint); }
.case-hero h1 { max-width:880px; margin:13px 0 12px; overflow-wrap:anywhere; font:700 clamp(42px,6vw,78px)/.9 var(--display); letter-spacing:-.06em; }
.case-hero p { max-width:660px; margin:0; color:var(--muted); }
.case-meta-row { display:flex; flex-wrap:wrap; align-items:center; gap:12px; margin-top:22px; color:var(--muted); font:11px var(--mono); }
.chip { display:inline-flex; align-items:center; gap:7px; padding:6px 9px; border:1px solid rgba(156,240,205,.35); color:var(--mint); font:10px var(--mono); letter-spacing:.07em; text-transform:uppercase; }
.chip.risk { border-color:rgba(242,190,114,.45); color:var(--amber); }
.object-grid { display:grid; grid-template-columns:repeat(5,1fr); gap:8px; margin:24px 0 40px; }
.object-card { padding:15px; border:1px solid var(--line); background:var(--surface); }
.object-card span { display:block; color:var(--muted-dark); font:10px var(--mono); text-transform:uppercase; }
.object-card strong { display:block; margin-top:11px; color:var(--ink); font:700 26px var(--mono); }
.case-layout { display:grid; grid-template-columns:minmax(0,1fr) 270px; gap:34px; align-items:start; }
.trace-heading { display:flex; justify-content:space-between; align-items:end; gap:18px; margin-bottom:20px; }
.trace-heading h2 { margin:7px 0 0; font:700 29px var(--display); letter-spacing:-.04em; }
.timeline { position:relative; padding:4px 0 0 31px; }
.timeline::before { content:""; position:absolute; top:13px; bottom:16px; left:8px; width:1px; background:linear-gradient(var(--mint-strong), var(--line), transparent); }
.trace-event { position:relative; margin-bottom:13px; padding:15px 17px; border:1px solid var(--line); background:var(--surface); }
.trace-event::before { content:""; position:absolute; left:-28px; top:18px; width:9px; height:9px; border:3px solid var(--canvas); border-radius:50%; background:var(--mint-strong); box-shadow:0 0 0 1px var(--mint-strong); }
.trace-event.risk::before { background:var(--amber); box-shadow:0 0 0 1px var(--amber); }
.trace-event-top { display:flex; justify-content:space-between; gap:15px; color:var(--muted-dark); font:10px var(--mono); }
.trace-kind { color:var(--mint); letter-spacing:.1em; text-transform:uppercase; }
.trace-event.risk .trace-kind { color:var(--amber); }
.trace-event h3 { margin:8px 0 4px; color:var(--ink); font:600 17px var(--display); }
.trace-event p { margin:0; color:var(--muted); font-size:12px; }
.trace-event details { margin-top:13px; border-top:1px solid var(--line); }
.trace-event summary { padding-top:10px; cursor:pointer; color:var(--muted-dark); font:10px var(--mono); }
pre { max-height:330px; overflow:auto; margin:10px 0 0; padding:14px; border:1px solid var(--line); background:#0a131c; color:#dbe8e3; font:11px/1.6 var(--mono); white-space:pre-wrap; overflow-wrap:anywhere; }
.case-aside { display:grid; gap:12px; }
.aside-card { padding:18px; border:1px solid var(--line); background:var(--surface); }
.aside-card h3 { margin:7px 0 15px; font:700 21px var(--display); letter-spacing:-.03em; }
.aside-card p { margin:0; color:var(--muted); font-size:12px; }
.aside-card .api-link { display:block; margin-top:15px; overflow-wrap:anywhere; font:10px var(--mono); }
.api-note { color:var(--muted-dark); font-size:11px; }
.good { color:var(--mint)!important; } .warn { color:var(--amber)!important; }
@media (max-width:1050px) { .workspace { grid-template-columns:168px minmax(0,1fr); } .content { padding-inline:34px; } .hero { grid-template-columns:minmax(0,1fr) 210px; gap:25px; } .case-layout { grid-template-columns:minmax(0,1fr) 230px; } }
@media (max-width:800px) { .topbar { padding:0 20px; } .topbar-meta { gap:12px; } .topbar-meta .topbar-link { display:none; } .workspace { display:block; } .rail { min-height:auto; padding:12px 20px; border-right:0; border-bottom:1px solid var(--line); } .rail-kicker, .rail-contract { display:none; } .rail-nav { display:flex; overflow:auto; gap:4px; } .nav-item { flex:0 0 auto; grid-template-columns:auto 1fr; padding:9px 11px; } .content { padding:42px 22px 60px; } .hero { grid-template-columns:1fr; } .hero-readout { max-width:none; } .metric-grid { grid-template-columns:repeat(2,minmax(0,1fr)); } .split-grid, .case-layout { grid-template-columns:1fr; } .case-aside { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media (max-width:570px) { .brand-sub { display:none; } .topbar-meta { font-size:10px; } .hero h1 { font-size:53px; } .signal-panel { padding:18px; overflow:hidden; } .signal-rail { grid-template-columns:repeat(5,150px); width:max-content; } .signal-panel { overflow-x:auto; } .case-grid { grid-template-columns:1fr; } .object-grid { grid-template-columns:repeat(2,1fr); } .object-card:last-child { grid-column:1/-1; } .case-aside { grid-template-columns:1fr; } .footer { display:block; } .footer span { display:block; margin-top:8px; } }
@media (prefers-reduced-motion:reduce) { html { scroll-behavior:auto; } *, *::before, *::after { animation-duration:.01ms!important; animation-iteration-count:1!important; transition-duration:.01ms!important; } }
"""


def _json(value: object) -> object:
    try:
        return json.loads(value) if isinstance(value, str) else value
    except json.JSONDecodeError:
        return value


def _layout(title: str, content: str) -> str:
    return f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='theme-color' content='#0a1119'><title>{escape(title)} · Control Plane</title><style>{PALETTE}</style></head><body>{content}</body></html>"


def _time(value: object) -> str:
    return str(value or "not recorded").replace("T", " ").split(".")[0].replace("+00:00", "Z")


def _nav(active: str) -> str:
    items = [("01", "Overview", "/", "overview"), ("02", "Cases", "/#cases", "cases"),
             ("03", "Posture", "/#posture", "posture"), ("04", "API metrics", "/v1/metrics", "api")]
    links = "".join(
        f"<a class='nav-item' href='{href}' {'aria-current=\"page\"' if active == key else ''}><span class='nav-index'>{number}</span><span>{label}</span></a>"
        for number, label, href, key in items
    )
    return f"<aside class='rail' aria-label='Primary navigation'><div class='rail-kicker'>Workspace</div><nav class='rail-nav'>{links}</nav><div class='rail-contract'><div class='section-kicker'>Operating contract</div><strong>Evidence over assertion.</strong><p>Every action is synthetic, reviewable, and tied to a trace.</p></div></aside>"


def _shell(active: str, body: str) -> str:
    topbar = """<header class='topbar'><a class='brand' href='/'><span class='brand-symbol' aria-hidden='true'><span>CP</span></span><span>Control Plane</span><span class='brand-sub'>IT and SecOps / 01</span></a><div class='topbar-meta'><span class='topbar-status'><span class='status-dot' aria-hidden='true'></span>Core online</span><a class='topbar-link' href='/v1/metrics'>JSON API</a><span>UTC / synthetic</span></div></header>"""
    return f"<a class='skip-link' href='#main'>Skip to workspace</a>{topbar}<div class='workspace'>{_nav(active)}<main id='main' class='content'>{body}</main></div>"


def _case_tone(denials: int) -> str:
    return "risk" if denials else ""


def _case_status(denials: int, verified: int) -> tuple[str, str]:
    if denials:
        return "review", "Policy exception recorded"
    if verified:
        return "verified", "Closure evidence is fresh"
    return "active", "Trace is still open"


def render_index(service: LabService) -> str:
    metrics = service.metrics()
    cases = service.db.query_all("""SELECT correlation_id, MAX(created_at) AS last_seen, COUNT(*) AS records,
        SUM(CASE WHEN outcome = 'denied' THEN 1 ELSE 0 END) AS denials
        FROM audit_events GROUP BY correlation_id ORDER BY last_seen DESC LIMIT 20""")
    metric_specs = [("events", "Events received", "ledger intake"), ("tickets", "Tickets created", "ITSM work opened"),
                    ("policy_denials", "Policy denials", "control boundary"), ("verified_evidence", "Verified evidence", "closure proof")]
    metric_html = "".join(f"<article class='metric-card'><span class='metric-label'>{escape(label)}</span><strong class='metric-value'>{escape(str(metrics[key]))}</strong><span class='metric-foot'>{escape(foot)}</span></article>" for key, label, foot in metric_specs)
    case_cards = []
    for row in cases:
        denials = int(row.get("denials") or 0)
        verified = int(service.db.query_one("SELECT COUNT(*) AS count FROM evidence WHERE correlation_id = ? AND status = 'verified'", (row["correlation_id"],))["count"])
        status, status_note = _case_status(denials, verified)
        tone = _case_tone(denials)
        case_cards.append(f"<a class='case-card {tone}' href='/cases/{quote(row['correlation_id'])}'><span class='case-card-bar' aria-hidden='true'></span><span class='case-card-main'><span class='case-card-kicker'>{'exception review' if denials else 'workflow trace'}</span><h3>{escape(row['correlation_id'])}</h3><span class='case-card-meta'><span>{escape(str(row['records']))} records</span><span>{escape(_time(row['last_seen']))}</span></span></span><span class='case-card-status' title='{escape(status_note)}'>{escape(status)}</span></a>")
    cases_html = "".join(case_cards) or "<div class='empty-case'>No case threads yet. Run <code>make seed</code>, then a scenario to create the first trace.</div>"
    signal_steps = [("Identity", "MFA / access", "live" if metrics["tickets"] else ""), ("Endpoint", "posture / inventory", "live" if metrics["verified_evidence"] else ""),
                    ("Detection", "Wazuh / scanner", "live" if metrics["alerts"] else ""), ("Decision", "approval gate", "gate" if metrics["policy_denials"] else ""),
                    ("Evidence", "fresh closure", "live" if metrics["verified_evidence"] else "")]
    signal_html = "".join(f"<div class='signal-step {tone}'><div class='signal-step-head'><span class='signal-node' aria-hidden='true'></span><span class='signal-step-label'>{escape(label)}</span></div><span class='signal-step-meta'>{escape(meta)}</span></div>" for label, meta, tone in signal_steps)
    content = f"""<header class='hero'><div><div class='hero-kicker'>Evidence desk / operational overview</div><h1>Operate the <em>messy middle.</em></h1><p class='lede'>Follow an identity change from request to device state, security decision, and closure proof - with every handoff visible.</p></div><aside class='hero-readout' aria-label='Control Plane status'><div class='readout-top'><span>System posture</span><span>01 / live</span></div><div class='readout-signal'><span class='status-dot' aria-hidden='true'></span>Core online</div><div class='readout-line'><span>audit chain</span><strong class='good'>{escape(str(metrics['audit_chain']))}</strong></div><div class='readout-line'><span>dead letters</span><strong class='{'warn' if metrics['dead_letter_events'] else ''}'>{escape(str(metrics['dead_letter_events']))}</strong></div></aside></header><section class='metric-grid' aria-label='Control Plane metrics'>{metric_html}</section><section id='posture' class='section-block'><div class='section-heading'><div><div class='section-kicker'>Signal rail</div><h2>From request to proof</h2><p>One control surface for the handoffs that usually disappear between teams.</p></div><span class='quiet-link'>canonical state / PostgreSQL</span></div><div class='signal-panel'><div class='signal-header'><div><div class='section-kicker'>Current operating path</div><h2>Trace the chain, then inspect the exception.</h2></div><span class='quiet-link'>synthetic / non-production</span></div><div class='signal-rail'>{signal_html}</div></div></section><section id='cases' class='section-block'><div class='section-heading'><div><div class='section-kicker'>Investigations</div><h2>Recent case threads</h2><p>Each thread has a stable correlation ID and an inspectable causal trail.</p></div><a class='quiet-link' href='/v1/cases'>Open JSON index ↗</a></div><div class='split-grid'><div class='case-grid'>{cases_html}</div><aside class='panel side-panel'><div class='section-kicker'>Control readout</div><h3>Proof before closure.</h3><div class='readout-list'><div class='readout-item'><span>Policy decisions</span><strong>{escape(str(metrics['policy_denials']))} denied</strong></div><div class='readout-item'><span>Benign baseline</span><strong>{escape(f"{metrics['synthetic_benign_rate']:.0%}")} measured</strong></div><div class='readout-item'><span>Evidence state</span><strong class='good'>{escape(str(metrics['verified_evidence']))} verified</strong></div><div class='readout-item'><span>Profiles</span><strong>core / optional</strong></div></div></aside></div></section><footer class='footer'><span>Control Plane - offline-first - synthetic only</span><span><a href='/v1/metrics'>metrics API</a> - Wazuh and scanner profiles remain optional</span></footer>"""
    return _layout("Evidence desk", _shell("overview", content))


def render_case(service: LabService, correlation_id: str) -> str:
    trace = service.trace(correlation_id)
    metrics = service.metrics()
    timeline = [(row.get("created_at", ""), "event", row.get("status", "received"), f"{row.get('source', 'source')} event", row) for row in trace["events"]]
    timeline += [(row.get("created_at", ""), "alert", row.get("disposition", "new"), f"Alert / {row.get('rule_id', 'finding')}", row) for row in trace["alerts"]]
    timeline += [(row.get("created_at", ""), "ticket", row.get("status", "new"), row.get("title", "Ticket"), row) for row in trace["tickets"]]
    timeline += [(row.get("created_at", ""), "change", row.get("status", "pending"), row.get("title", "Change"), row) for row in trace["changes"]]
    timeline += [(row.get("created_at", ""), "approval", row.get("decision", "pending"), "Approval decision", row) for row in trace["approvals"]]
    timeline += [(row.get("created_at", ""), "policy", row.get("decision", "unknown"), f"Policy / {row.get('action', 'decision')}", row) for row in trace["policy_decisions"]]
    timeline += [(row.get("created_at", ""), "audit", row.get("outcome", "recorded"), row.get("action", "Audit record"), row) for row in trace["audit"]]
    timeline += [(row.get("created_at", ""), "evidence", row.get("status", "captured"), row.get("kind", "Evidence"), row) for row in trace["evidence"]]
    timeline.sort(key=lambda item: (item[0], item[1]))
    timeline_html = "".join(
        f"<article class='trace-event {_case_tone(1 if item[2] in {'denied','failed','rejected','stale'} else 0)}'><div class='trace-event-top'><span class='trace-kind'>{escape(item[1])}</span><time>{escape(_time(item[0]))}</time></div><h3>{escape(str(item[3]))}</h3><p>{escape(str(item[2]).replace('_', ' '))} · correlation-linked record</p><details><summary>Inspect record</summary><pre>{escape(json.dumps(_json(item[4]), indent=2, sort_keys=True, default=str))}</pre></details></article>"
        for item in timeline
    ) or "<div class='empty-case'>No trace records found for this correlation ID.</div>"
    denials = len([row for row in trace["audit"] if row.get("outcome") == "denied"])
    verified = len([row for row in trace["evidence"] if row.get("status") == "verified"])
    case_status, case_note = _case_status(denials, verified)
    status_class = "risk" if case_status == "review" else ""
    object_counts = [("Events", len(trace["events"])), ("Alerts", len(trace["alerts"])), ("Tickets", len(trace["tickets"])), ("Changes", len(trace["changes"])), ("Evidence", len(trace["evidence"]))]
    object_html = "".join(f"<div class='object-card'><span>{label}</span><strong>{count}</strong></div>" for label, count in object_counts)
    content = f"""<header class='case-hero'><a class='back-link' href='/'>← Back to evidence desk</a><div class='section-kicker'>Case file / correlation thread</div><h1>{escape(correlation_id)}</h1><p>A chronological, inspectable chain from source event to operational outcome.</p><div class='case-meta-row'><span class='chip {status_class}'><span class='status-dot' aria-hidden='true'></span>{escape(case_status)}</span><span>{escape(case_note)}</span><span>Audit chain: <strong class='good'>{escape(str(metrics['audit_chain']))}</strong></span></div></header><section class='object-grid' aria-label='Case object counts'>{object_html}</section><div class='case-layout'><section aria-labelledby='trace-heading'><div class='trace-heading'><div><div class='section-kicker'>Causal record</div><h2 id='trace-heading'>Trace timeline</h2></div><span class='quiet-link'>{len(timeline)} linked records</span></div><div class='timeline'>{timeline_html}</div></section><aside class='case-aside'><div class='aside-card'><div class='section-kicker'>Closure proof</div><h3>{verified} verified</h3><p>{'Fresh evidence supports the current case state.' if verified else 'No verified closure evidence is attached yet.'}</p></div><div class='aside-card'><div class='section-kicker'>Policy boundary</div><h3>{denials} denials</h3><p>{'A rejected or blocked action is preserved in the audit trail.' if denials else 'No denied actions recorded in this thread.'}</p><a class='api-link' href='/v1/traces/{quote(correlation_id)}'>Open trace JSON ↗</a></div><div class='aside-card'><div class='section-kicker'>Reading the record</div><p class='api-note'>Expand any item to inspect the normalized object. The raw payload remains beside its operational interpretation.</p></div></aside></div><footer class='footer'><span>Control Plane · synthetic case file</span><span><a href='/'>Return to overview</a> · audit-ready by construction</span></footer>"""
    return _layout(f"Case {correlation_id}", _shell("cases", content))
