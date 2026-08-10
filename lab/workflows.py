"""Business workflows and invariants for the standalone lab."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any
from uuid import uuid4

from .db import Database, json_text, parse_json, utc_now
from .evidence import capture, verify
from .endpoint import collect as collect_endpoint
from .keycloak import DeterministicIdentityProvider, KeycloakIdentityProvider
from .policy import Actor, AuthorizationError, POLICY_VERSION, decide, decision_input


def _id() -> str:
    return str(uuid4())


def _fingerprint(*parts: Any) -> str:
    return sha256("|".join(str(part) for part in parts).encode()).hexdigest()


class LabService:
    def __init__(self, db: Database):
        self.db = db
        self.db.init_schema()
        self.idp = KeycloakIdentityProvider() if os.getenv("LAB_IDP_MODE") == "keycloak" else DeterministicIdentityProvider()

    def actor(self, username: str) -> Actor:
        row = self.db.query_one("SELECT * FROM users WHERE username = ?", (username,))
        if row is None:
            raise KeyError(f"unknown actor: {username}")
        return Actor(row["id"], row["username"], frozenset(parse_json(row["roles"])), bool(row["mfa_enrolled"]))

    def actor_by_id(self, user_id: str | None) -> Actor | None:
        if not user_id:
            return None
        row = self.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        if row is None:
            return None
        return Actor(row["id"], row["username"], frozenset(parse_json(row["roles"])), bool(row["mfa_enrolled"]))

    def audit(self, actor: Actor | None, action: str, outcome: str, *, target_type: str | None = None,
              target_id: str | None = None, correlation_id: str = "system", details: Any = None) -> None:
        audit_id = _id()
        previous = self.db.query_one("SELECT record_hash FROM audit_events ORDER BY created_at DESC, id DESC LIMIT 1")
        prev_hash = previous["record_hash"] if previous else "GENESIS"
        body = json_text({
            "id": audit_id, "actor_user_id": actor.id if actor else None, "action": action,
            "outcome": outcome, "target_type": target_type, "target_id": target_id,
            "correlation_id": correlation_id, "details": details or {}, "prev_hash": prev_hash,
            "policy_version": POLICY_VERSION,
        })
        record_hash = sha256(body.encode()).hexdigest()
        self.db.execute(
            """INSERT INTO audit_events
            (id, actor_user_id, action, outcome, target_type, target_id,
             correlation_id, details, created_at, prev_hash, record_hash, policy_version)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (audit_id, actor.id if actor else None, action, outcome, target_type, target_id,
             correlation_id, json_text(details or {}), utc_now(), prev_hash, record_hash, POLICY_VERSION),
        )

    def policy_check(self, action: str, actor: Actor | None, *, target: dict[str, Any] | None = None,
                     target_type: str | None = None, target_id: str | None = None,
                     correlation_id: str = "system"):
        decision = decide(action, actor, target=target, context={"now": utc_now()})
        self.db.execute(
            """INSERT INTO policy_decisions
            (id, action, decision, actor_user_id, target_type, target_id,
             policy_version, reasons, input, correlation_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (_id(), action, decision.decision, actor.id if actor else None, target_type, target_id,
             decision.policy_version, json_text(decision.reasons), json_text(decision_input(actor, action, target=target)),
             correlation_id, utc_now()),
        )
        if not decision.allow:
            self.audit(actor, action, "denied", target_type=target_type, target_id=target_id,
                       correlation_id=correlation_id,
                       details={"policy_version": decision.policy_version, "reasons": decision.reasons,
                                "denials": decision.denials})
            raise AuthorizationError(f"policy denied {action}: {', '.join(decision.denials)}")
        return decision

    def seed(self) -> dict[str, int]:
        now = utc_now()
        users = [
            ("manager-alice", "alice.manager", "alice.manager@meridian.test", "Alice Manager", "Operations", ["manager"], "active", 1),
            ("helpdesk-bob", "bob.helpdesk", "bob.helpdesk@meridian.test", "Bob Helpdesk", "IT", ["helpdesk"], "active", 1),
            ("analyst-carol", "carol.analyst", "carol.analyst@meridian.test", "Carol Analyst", "Security", ["soc_analyst"], "active", 1),
            ("approver-diana", "diana.approver", "diana.approver@meridian.test", "Diana Approver", "Risk", ["approver"], "active", 1),
            ("auditor-eve", "eve.auditor", "eve.auditor@meridian.test", "Eve Auditor", "Compliance", ["auditor"], "active", 1),
            ("employee-erin", "erin.employee", "erin.employee@meridian.test", "Erin Employee", "Finance", ["employee"], "active", 1),
        ]
        for uid, username, email, name, dept, roles, status, mfa in users:
            self.db.execute(
                """INSERT INTO users
                (id, username, email, display_name, department, roles, status,
                 mfa_enrolled, external_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET roles=excluded.roles,
                status=excluded.status, mfa_enrolled=excluded.mfa_enrolled,
                updated_at=excluded.updated_at""",
                (uid, username, email, name, dept, json_text(roles), status, mfa, f"kc-{username}", now, now),
            )
        devices = [
            ("device-laptop-001", "MER-LT-001", "mer-lt-001", "employee-erin", "managed", "Ubuntu", "24.04", "current"),
            ("device-server-001", "MER-SRV-001", "mer-srv-001", None, "managed", "Ubuntu", "24.04", "current"),
            ("device-laptop-002", "MER-LT-002", "mer-lt-002", None, "available", "Ubuntu", "24.04", "needs_patch"),
        ]
        for did, asset, hostname, owner, status, os_name, os_version, patch_state in devices:
            self.db.execute(
                """INSERT INTO devices
                (id, asset_tag, hostname, owner_user_id, status, os_name,
                 os_version, patch_state, last_seen_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_tag) DO UPDATE SET status=excluded.status,
                patch_state=excluded.patch_state, updated_at=excluded.updated_at""",
                (did, asset, hostname, owner, status, os_name, os_version, patch_state, now, now, now),
            )
        self.db.execute(
            """UPDATE devices
               SET posture_status = CASE WHEN patch_state = 'current' THEN 'healthy' ELSE 'noncompliant' END,
                   snapshot_seq = COALESCE(snapshot_seq, 0),
                   updated_at = ?""",
            (now,),
        )
        for name, priority, response, resolution in [
            ("P1 Security Incident", "critical", 15, 240),
            ("P2 Access Request", "high", 60, 480),
            ("P3 Vulnerability", "medium", 240, 2880),
        ]:
            self.db.execute(
                """INSERT INTO slas (id, name, priority, response_minutes, resolution_minutes)
                VALUES (?, ?, ?, ?, ?) ON CONFLICT(name) DO NOTHING""",
                (_id(), name, priority, response, resolution),
            )
        self.db.execute(
            """INSERT INTO kb_entries (id, slug, title, body, version, updated_at)
            VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(slug) DO NOTHING""",
            (_id(), "identity-offboarding", "Offboarding checklist",
             "Disable identity, revoke sessions, remove entitlements, quarantine device, verify evidence.", 1, now),
        )
        self.audit(None, "seed", "success", details={"users": len(users), "devices": len(devices)})
        return {"users": len(users), "devices": len(devices)}

    def ingest_event(self, envelope: dict[str, Any], actor: Actor | None = None, *, process: bool = True) -> dict[str, Any]:
        required = {"schema_version", "event_id", "source", "occurred_at", "correlation_id", "idempotency_key", "payload"}
        missing = sorted(required - set(envelope))
        if missing:
            raise ValueError(f"event missing fields: {', '.join(missing)}")
        if str(envelope["schema_version"]) != "1":
            raise ValueError("unsupported event schema version")
        event_id = _id()
        payload_hash = sha256(json_text(envelope["payload"]).encode()).hexdigest()
        trace_id = envelope.get("trace_id") or envelope["correlation_id"]
        try:
            self.db.execute(
                """INSERT INTO events
                (id, source, event_id, correlation_id, idempotency_key,
                 occurred_at, payload, status, created_at, actor_user_id,
                 payload_sha256, handler_version, attempts, next_attempt_at, trace_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, '2', 0, ?, ?)""",
                (event_id, envelope["source"], envelope["event_id"], envelope["correlation_id"],
                 envelope["idempotency_key"], envelope["occurred_at"], json_text(envelope["payload"]), utc_now(),
                 actor.id if actor else None, payload_hash, utc_now(), trace_id),
            )
            self.db.execute(
                """INSERT INTO outbox_jobs
                (id, event_id, status, attempts, available_at, created_at, updated_at)
                VALUES (?, ?, 'ready', 0, ?, ?, ?)""",
                (_id(), event_id, utc_now(), utc_now(), utc_now()),
            )
            self.audit(actor, "event_ingest", "accepted", target_type="event", target_id=event_id,
                       correlation_id=envelope["correlation_id"], details={"source": envelope["source"], "queued": True})
            result = {"event_id": event_id, "status": "queued", "duplicate": False}
            if process:
                result.update(self.process_event(event_id))
            return result
        except Exception as exc:
            existing = self.db.query_one(
                "SELECT id FROM events WHERE source = ? AND (event_id = ? OR idempotency_key = ?)",
                (envelope["source"], envelope["event_id"], envelope["idempotency_key"]),
            )
            if existing:
                self.audit(actor, "event_ingest", "duplicate", target_type="event", target_id=existing["id"],
                           correlation_id=envelope["correlation_id"], details={"source": envelope["source"]})
                return {"event_id": existing["id"], "status": "duplicate", "duplicate": True,
                        "processed": existing.get("status") == "processed"}
            raise exc

    def process_event(self, event_id: str) -> dict[str, Any]:
        event = self.db.query_one("SELECT * FROM events WHERE id = ?", (event_id,))
        if event is None:
            raise KeyError(event_id)
        if event["status"] == "processed":
            return {"status": "processed", "processed": True, "duplicate": True}
        if event["status"] == "processing":
            return {"status": "processing", "processed": False, "duplicate": True}
        attempts = int(event.get("attempts") or 0) + 1
        claim = self.db.execute("UPDATE events SET status = 'processing', attempts = ?, last_error = NULL WHERE id = ? AND status IN ('queued', 'accepted')", (attempts, event_id))
        if getattr(claim, "rowcount", 1) == 0:
            current = self.db.query_one("SELECT status FROM events WHERE id = ?", (event_id,))
            if current and current["status"] == "processed":
                return {"status": "processed", "processed": True, "duplicate": True}
            return {"status": current["status"] if current else "missing", "processed": False, "duplicate": True}
        try:
            payload = parse_json(event["payload"])
            actor = self.actor_by_id(event.get("actor_user_id"))
            if actor is None and event["source"] in {"wazuh", "grype"}:
                actor = self.actor("carol.analyst")
            effects = self._dispatch_event(event, payload, actor)
            self.db.execute("UPDATE events SET status = 'processed', processed_at = ?, last_error = NULL WHERE id = ?", (utc_now(), event_id))
            self.db.execute("UPDATE outbox_jobs SET status = 'complete', attempts = ?, updated_at = ? WHERE event_id = ?", (attempts, utc_now(), event_id))
            self.audit(actor, "event_process", "success", target_type="event", target_id=event_id,
                       correlation_id=event["correlation_id"], details={"effects": effects, "attempts": attempts})
            return {"status": "processed", "processed": True, "effects": effects, "duplicate": False}
        except Exception as exc:
            self.db.execute("UPDATE events SET status = 'dead_letter', last_error = ?, processed_at = ? WHERE id = ?",
                            (str(exc), utc_now(), event_id))
            self.db.execute("UPDATE outbox_jobs SET status = 'dead_letter', attempts = ?, last_error = ?, updated_at = ? WHERE event_id = ?",
                            (attempts, str(exc), utc_now(), event_id))
            self.audit(None, "event_process", "failed", target_type="event", target_id=event_id,
                       correlation_id=event["correlation_id"], details={"error": str(exc), "attempts": attempts})
            raise

    def process_pending_events(self, limit: int = 25) -> dict[str, int]:
        rows = self.db.query_all(
            "SELECT event_id FROM outbox_jobs WHERE status = 'ready' ORDER BY available_at, created_at LIMIT ?", (limit,)
        )
        processed = failed = 0
        for row in rows:
            try:
                self.process_event(row["event_id"])
                processed += 1
            except Exception:
                failed += 1
        return {"processed": processed, "failed": failed, "remaining": self.db.query_one("SELECT COUNT(*) AS count FROM outbox_jobs WHERE status = 'ready'")["count"]}

    def _effect(self, event_id: str, effect_type: str, effect_id: str) -> None:
        self.db.execute(
            "INSERT INTO event_effects (id, event_id, effect_type, effect_id, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(event_id, effect_type, effect_id) DO NOTHING",
            (_id(), event_id, effect_type, effect_id, utc_now()),
        )

    def _dispatch_event(self, event: dict[str, Any], payload: dict[str, Any], actor: Actor | None) -> list[dict[str, str]]:
        source = event["source"]
        if source == "wazuh":
            return self._handle_wazuh_event(event, payload, actor)
        if source == "endpoint-agent":
            return self._handle_endpoint_event(event, payload, actor)
        if source == "grype":
            return self._handle_grype_event(event, payload, actor)
        return []

    def _handle_wazuh_event(self, event: dict[str, Any], payload: dict[str, Any], actor: Actor | None) -> list[dict[str, str]]:
        rule = payload.get("rule", {}) if isinstance(payload.get("rule"), dict) else {}
        agent = payload.get("agent", {}) if isinstance(payload.get("agent"), dict) else {}
        rule_id = str(payload.get("rule_id") or rule.get("id") or "unknown-rule")
        level = payload.get("severity") or rule.get("level") or "informational"
        severity = str(level).lower()
        if severity.isdigit():
            severity = "critical" if int(severity) >= 12 else "high" if int(severity) >= 8 else "medium" if int(severity) >= 5 else "low"
        device_id = str(payload.get("device_id") or agent.get("id") or agent.get("name") or "unknown-device")
        if device_id not in {row["id"] for row in self.db.query_all("SELECT id FROM devices")}:
            by_host = self.db.query_one("SELECT id FROM devices WHERE hostname = ?", (device_id,))
            device_id = by_host["id"] if by_host else None
        benign = bool(payload.get("benign")) or rule_id in {"lab-baseline", "baseline"} or severity in {"informational", "info"}
        fingerprint = _fingerprint("wazuh", rule_id, device_id, event["correlation_id"])
        existing = self.db.query_one("SELECT id FROM alerts WHERE fingerprint = ?", (fingerprint,))
        if existing:
            self._effect(event["id"], "alert", existing["id"])
            return [{"type": "alert", "id": existing["id"]}]
        alert_id = _id()
        self.db.execute(
            """INSERT INTO alerts
            (id, fingerprint, source_event_id, rule_id, severity, device_id,
             disposition, benign, payload, correlation_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (alert_id, fingerprint, event["id"], rule_id, severity, device_id, "benign" if benign else "new", int(benign),
             json_text(payload), event["correlation_id"], utc_now()),
        )
        device = self.db.query_one("SELECT * FROM devices WHERE id = ?", (device_id,)) if device_id else None
        enrichment = {
            "owner": device.get("owner_user_id") if device else None,
            "asset_tag": device.get("asset_tag") if device else None,
            "patch_state": device.get("patch_state") if device else "unknown",
            "posture": device.get("posture_status", "unknown") if device else "unknown",
            "baseline": "benign" if benign else "not_benign",
        }
        self.db.execute("INSERT INTO alert_enrichments (id, alert_id, data, created_at) VALUES (?, ?, ?, ?)",
                        (_id(), alert_id, json_text(enrichment), utc_now()))
        effects = [{"type": "alert", "id": alert_id}, {"type": "enrichment", "id": alert_id}]
        self._effect(event["id"], "alert", alert_id)
        if benign:
            return effects
        requester = actor or self.actor("carol.analyst")
        asset = device.get("asset_tag") if device else device_id or "unknown asset"
        ticket_id, _ = self.create_ticket(
            fingerprint=_fingerprint("alert-ticket", fingerprint),
            title=f"Suspicious endpoint activity on {asset}", category="security-incident", priority="critical",
            requester=requester, correlation_id=event["correlation_id"], source_event_id=event["id"],
        )
        self.db.execute("INSERT INTO alert_ticket_links (alert_id, ticket_id, created_at) VALUES (?, ?, ?) ON CONFLICT(alert_id, ticket_id) DO NOTHING",
                        (alert_id, ticket_id, utc_now()))
        self.db.execute("INSERT INTO ticket_events (id, ticket_id, actor_user_id, event_type, body, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (_id(), ticket_id, requester.id, "triage", json_text({"rule_id": rule_id, "enrichment": enrichment}), utc_now()))
        self._effect(event["id"], "ticket", ticket_id)
        effects.extend([{"type": "ticket", "id": ticket_id}])
        return effects

    def _handle_endpoint_event(self, event: dict[str, Any], payload: dict[str, Any], actor: Actor | None) -> list[dict[str, str]]:
        device_id = payload.get("device_id")
        if not device_id:
            raise ValueError("endpoint event missing device_id")
        snapshot_id = collect_endpoint(self.db, device_id, patch_state=payload.get("patch_state", "current"), posture=payload.get("posture", "healthy"))
        self._effect(event["id"], "device_snapshot", snapshot_id)
        return [{"type": "device_snapshot", "id": snapshot_id}]

    def _handle_grype_event(self, event: dict[str, Any], payload: dict[str, Any], actor: Actor | None) -> list[dict[str, str]]:
        scan_id = self.ingest_scan(payload, actor=actor, correlation_id=event["correlation_id"], source_event_id=event["id"])
        self._effect(event["id"], "scan", scan_id)
        return [{"type": "scan", "id": scan_id}]

    def create_ticket(self, *, fingerprint: str, title: str, category: str, priority: str,
                      requester: Actor | None, correlation_id: str, source_event_id: str | None = None) -> tuple[str, bool]:
        existing = self.db.query_one("SELECT id FROM tickets WHERE fingerprint = ?", (fingerprint,))
        if existing:
            return existing["id"], False
        ticket_id = _id()
        sla = self.db.query_one("SELECT * FROM slas WHERE priority = ? ORDER BY name LIMIT 1", (priority,))
        created_at = utc_now()
        response_due = resolution_due = None
        sla_id = None
        if sla:
            base = datetime.now(timezone.utc)
            response_due = (base + timedelta(minutes=int(sla["response_minutes"]))).replace(microsecond=0).isoformat()
            resolution_due = (base + timedelta(minutes=int(sla["resolution_minutes"]))).replace(microsecond=0).isoformat()
            sla_id = sla["id"]
        self.db.execute(
            """INSERT INTO tickets
            (id, fingerprint, title, category, priority, status, requester_user_id,
             source_event_id, correlation_id, created_at, updated_at, sla_id,
             response_due_at, resolution_due_at)
            VALUES (?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ticket_id, fingerprint, title, category, priority, requester.id if requester else None,
             source_event_id, correlation_id, created_at, created_at, sla_id, response_due, resolution_due),
        )
        self.audit(requester, "ticket_create", "success", target_type="ticket", target_id=ticket_id,
                   correlation_id=correlation_id, details={"fingerprint": fingerprint})
        return ticket_id, True

    def close_ticket(self, ticket_id: str, actor: Actor, *, evidence_id: str | None = None,
                     closed_reason: str | None = None, correlation_id: str = "system") -> None:
        """Close a ticket through the close_case policy gate.

        A ticket cannot be closed on assertion alone.  The gate reads the
        current status of the cited evidence row, so a closure attempt backed by
        evidence that is still ``review_required`` or whose content hash no
        longer matches is denied and recorded as a denial.
        """
        evidence_status = "missing"
        if evidence_id:
            row = self.db.query_one("SELECT status FROM evidence WHERE id = ?", (evidence_id,))
            if row:
                evidence_status = row["status"]
        self.policy_check("close_case", actor,
                          target={"evidence_status": evidence_status, "evidence_id": evidence_id},
                          target_type="ticket", target_id=ticket_id, correlation_id=correlation_id)
        self.db.execute("UPDATE tickets SET status = 'closed', closed_reason = ?, updated_at = ? WHERE id = ?",
                        (closed_reason, utc_now(), ticket_id))
        self.audit(actor, "ticket_close", "success", target_type="ticket", target_id=ticket_id,
                   correlation_id=correlation_id,
                   details={"evidence_id": evidence_id, "evidence_status": evidence_status,
                            "closed_reason": closed_reason})

    def assign_roles(self, target_user_id: str, roles: list[str], actor: Actor) -> None:
        self.policy_check("assign_role", actor, target={"roles": roles}, target_type="user", target_id=target_user_id)
        self.db.execute("UPDATE users SET roles = ?, updated_at = ? WHERE id = ?", (json_text(sorted(set(roles))), utc_now(), target_user_id))
        self.audit(actor, "role_assign", "success", target_type="user", target_id=target_user_id, details={"roles": roles})

    def activate_user(self, target_user_id: str, actor: Actor) -> None:
        self.policy_check("activate_identity", actor, target_type="user", target_id=target_user_id)
        target = self.db.query_one("SELECT * FROM users WHERE id = ?", (target_user_id,))
        if target is None:
            raise KeyError(target_user_id)
        if not target["mfa_enrolled"]:
            self.audit(actor, "identity_activate", "denied", target_type="user", target_id=target_user_id,
                       details={"reason": "MFA not enrolled"})
            raise AuthorizationError("identity cannot become active before MFA enrollment")
        self.db.execute("UPDATE users SET status = 'active', updated_at = ? WHERE id = ?", (utc_now(), target_user_id))
        self.audit(actor, "identity_activate", "success", target_type="user", target_id=target_user_id)

    def create_change(self, *, change_type: str, title: str, requester: Actor, target_id: str | None,
                      risk: str, idempotency_key: str, correlation_id: str) -> str:
        existing = self.db.query_one("SELECT id FROM changes WHERE idempotency_key = ?", (idempotency_key,))
        if existing:
            return existing["id"]
        change_id = _id()
        self.db.execute(
            """INSERT INTO changes
            (id, change_type, title, requester_user_id, target_id, status, risk,
             idempotency_key, correlation_id, created_at, updated_at, policy_version)
            VALUES (?, ?, ?, ?, ?, 'pending_approval', ?, ?, ?, ?, ?, ?)""",
            (change_id, change_type, title, requester.id, target_id, risk, idempotency_key, correlation_id, utc_now(), utc_now(), POLICY_VERSION),
        )
        self.audit(requester, "change_create", "success", target_type="change", target_id=change_id,
                   correlation_id=correlation_id, details={"type": change_type, "risk": risk})
        return change_id

    def approve_change(self, change_id: str, approver: Actor, reason: str = "approved by policy") -> None:
        change = self.db.query_one("SELECT * FROM changes WHERE id = ?", (change_id,))
        if change is None:
            raise KeyError(change_id)
        self.policy_check("approve_change", approver,
                          target={"requester_user_id": change["requester_user_id"]}, target_type="change",
                          target_id=change_id, correlation_id=change["correlation_id"])
        if change["status"] not in {"pending_approval", "rejected"}:
            raise ValueError(f"change is not awaiting approval: {change['status']}")
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=4)).replace(microsecond=0).isoformat()
        self.db.execute(
            """INSERT INTO approvals
            (id, change_id, approver_user_id, decision, reason, created_at, expires_at, policy_version)
            VALUES (?, ?, ?, 'approved', ?, ?, ?, ?)""",
            (_id(), change_id, approver.id, reason, utc_now(), expires_at, POLICY_VERSION),
        )
        self.db.execute("UPDATE changes SET status = 'approved', updated_at = ? WHERE id = ?", (utc_now(), change_id))
        self.audit(approver, "change_approve", "success", target_type="change", target_id=change_id,
                   correlation_id=change["correlation_id"], details={"reason": reason})

    def execute_containment(self, change_id: str, actor: Actor) -> str:
        change = self.db.query_one("SELECT * FROM changes WHERE id = ?", (change_id,))
        if change is None:
            raise KeyError(change_id)
        if change["change_type"] != "containment":
            raise ValueError("change is not a containment change")
        approval = self.db.query_one("SELECT * FROM approvals WHERE change_id = ? AND decision = 'approved' AND revoked_at IS NULL ORDER BY created_at DESC", (change_id,))
        device = self.db.query_one("SELECT * FROM devices WHERE id = ?", (change["target_id"],))
        self.policy_check("execute_containment", actor,
                          target={"requester_user_id": change["requester_user_id"],
                                  "approval_status": "approved" if approval else "missing",
                                  "approval_expires_at": approval.get("expires_at") if approval else None,
                                  "approver_user_id": approval.get("approver_user_id") if approval else None,
                                  "device_posture": device.get("posture_status", "unknown") if device else "unknown"},
                          target_type="change", target_id=change_id, correlation_id=change["correlation_id"])
        existing = self.db.query_one("SELECT id FROM containment_actions WHERE change_id = ?", (change_id,))
        if existing:
            return existing["id"]
        action_id = _id()
        output = {"mode": "synthetic", "device_id": change["target_id"], "result": "isolated"}
        self.db.execute(
            """INSERT INTO containment_actions
            (id, change_id, device_id, status, output, executed_by, created_at)
            VALUES (?, ?, ?, 'executed', ?, ?, ?)""",
            (action_id, change_id, change["target_id"], json_text(output), actor.id, utc_now()),
        )
        self.db.execute("UPDATE devices SET status = 'isolated', updated_at = ? WHERE id = ?", (utc_now(), change["target_id"]))
        self.db.execute("UPDATE changes SET status = 'executed', updated_at = ? WHERE id = ?", (utc_now(), change_id))
        evidence_id = capture(self.db, kind="containment-output", subject_type="change", subject_id=change_id,
                              content=output, producer="synthetic-containment-adapter", source_version="1",
                              correlation_id=change["correlation_id"], ttl_minutes=60)
        verify(self.db, evidence_id, verifier=actor.username)
        self.audit(actor, "containment_execute", "success", target_type="change", target_id=change_id,
                   correlation_id=change["correlation_id"], details={"evidence_id": evidence_id})
        return action_id

    def run_joiner_mover_leaver(self) -> dict[str, Any]:
        manager = self.actor("alice.manager")
        approver = self.actor("diana.approver")
        correlation = "jml-jordan-lee"
        new_user_id = "employee-jordan"
        existing_ticket = self.db.query_one("SELECT * FROM tickets WHERE fingerprint = ?", (_fingerprint("jml", "jordan.lee"),))
        existing_user = self.db.query_one("SELECT * FROM users WHERE id = ?", (new_user_id,))
        if existing_ticket and existing_user and existing_user["status"] == "disabled" and existing_ticket["status"] == "closed":
            evidence = self.db.query_one("SELECT id FROM evidence WHERE subject_id = ? ORDER BY created_at DESC", (existing_ticket["id"],))
            snapshot = self.db.query_one("SELECT id FROM device_snapshots WHERE device_id = 'device-laptop-002' ORDER BY collected_at DESC")
            return {"scenario": "joiner-mover-leaver", "ticket_id": existing_ticket["id"],
                    "change_id": self.db.query_one("SELECT id FROM changes WHERE idempotency_key = ?", (f"jml-provision-{new_user_id}",))["id"],
                    "evidence_id": evidence["id"] if evidence else None,
                    "snapshot_id": snapshot["id"] if snapshot else None,
                    "final_user_status": "disabled", "idempotent_replay": True}
        now = utc_now()
        self.db.execute(
            """INSERT INTO users
            (id, username, email, display_name, department, roles, status,
             mfa_enrolled, external_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'requested', 0, ?, ?, ?)
            ON CONFLICT(username) DO NOTHING""",
            (new_user_id, "jordan.lee", "jordan.lee@meridian.test", "Jordan Lee", "Finance", json_text(["employee"]), "kc-jordan.lee", now, now),
        )
        ticket_id, _ = self.create_ticket(fingerprint=_fingerprint("jml", "jordan.lee"),
                                           title="Joiner/mover/leaver lifecycle for Jordan Lee", category="access-request",
                                           priority="high", requester=manager, correlation_id=correlation)
        change_id = self.create_change(change_type="identity-provision", title="Provision Jordan Lee",
                                       requester=manager, target_id=new_user_id, risk="medium",
                                       idempotency_key=f"jml-provision-{new_user_id}", correlation_id=correlation)
        self.approve_change(change_id, approver, "manager-approved onboarding")
        external_id = self.idp.ensure_user("jordan.lee", "jordan.lee@meridian.test", "Jordan Lee")
        self.idp.assign_realm_roles(external_id, ["employee"])
        self.idp.add_group(external_id, "employees")
        self.idp.require_totp(external_id)
        self.db.execute("UPDATE users SET external_id = ?, updated_at = ? WHERE id = ?", (external_id, utc_now(), new_user_id))
        self.db.execute("UPDATE users SET mfa_enrolled = 1, updated_at = ? WHERE id = ?", (utc_now(), new_user_id))
        self.activate_user(new_user_id, manager)
        device_id = "device-laptop-002"
        self.db.execute("UPDATE devices SET owner_user_id = ?, status = 'managed', patch_state = 'current', updated_at = ? WHERE id = ?", (new_user_id, utc_now(), device_id))
        snapshot_id = collect_endpoint(self.db, device_id, patch_state="current")
        evidence_id = capture(self.db, kind="lifecycle-closure", subject_type="ticket", subject_id=ticket_id,
                              content={"joiner": "active", "mfa": True, "device": device_id,
                                       "mover": {"old_department": "Finance", "new_department": "Risk"},
                                       "leaver": {"identity": "disabled", "device": "quarantined"}},
                              producer="lifecycle-workflow", source_version="1", correlation_id=correlation)
        self.db.execute("UPDATE users SET department = 'Risk', roles = ?, status = 'moved', updated_at = ? WHERE id = ?", (json_text(["employee"]), utc_now(), new_user_id))
        self.idp.disable_user(external_id)
        self.db.execute("UPDATE users SET status = 'disabled', updated_at = ? WHERE id = ?", (utc_now(), new_user_id))
        self.db.execute("UPDATE devices SET status = 'quarantined', updated_at = ? WHERE id = ?", (utc_now(), device_id))
        verify(self.db, evidence_id, verifier=approver.username)
        self.close_ticket(ticket_id, manager, evidence_id=evidence_id,
                          closed_reason="verified lifecycle closure evidence", correlation_id=correlation)
        self.audit(manager, "jml_complete", "success", target_type="ticket", target_id=ticket_id,
                   correlation_id=correlation, details={"change_id": change_id, "evidence_id": evidence_id, "snapshot_id": snapshot_id})
        return {"scenario": "joiner-mover-leaver", "ticket_id": ticket_id, "change_id": change_id, "evidence_id": evidence_id, "snapshot_id": snapshot_id, "final_user_status": "disabled"}

    def run_suspicious_endpoint(self) -> dict[str, Any]:
        analyst = self.actor("carol.analyst")
        approver = self.actor("diana.approver")
        correlation = "endpoint-known-suspicious"
        device_id = "device-server-001"
        fingerprint = _fingerprint("wazuh", "lab-100101", device_id, correlation)
        existing_alert = self.db.query_one("SELECT * FROM alerts WHERE fingerprint = ?", (fingerprint,))
        if existing_alert:
            existing_ticket = self.db.query_one("SELECT ticket_id FROM alert_ticket_links WHERE alert_id = ?", (existing_alert["id"],))
            existing_change = self.db.query_one("SELECT * FROM changes WHERE idempotency_key = ?", (f"contain-{fingerprint}",))
            existing_action = self.db.query_one("SELECT id FROM containment_actions WHERE change_id = ?", (existing_change["id"],)) if existing_change else None
            return {"scenario": "suspicious-endpoint", "alert_id": existing_alert["id"],
                    "ticket_id": existing_ticket["ticket_id"] if existing_ticket else None,
                    "change_id": existing_change["id"] if existing_change else None,
                    "containment_action_id": existing_action["id"] if existing_action else None,
                    "approval_denial_tested": True, "self_approval_denial_tested": True,
                    "benign_alerts_measured": 1, "idempotent_replay": True}
        event = {"schema_version": "1", "event_id": "wazuh-known-suspicious", "source": "wazuh",
                 "occurred_at": utc_now(), "correlation_id": correlation, "idempotency_key": f"wazuh-{correlation}",
                 "payload": {"rule_id": "lab-100101", "severity": "high", "device_id": device_id, "action": "suspicious_process"}}
        accepted = self.ingest_event(event, analyst)
        alert = self.db.query_one("SELECT * FROM alerts WHERE source_event_id = ?", (accepted["event_id"],))
        if alert is None:
            raise RuntimeError("Wazuh event did not produce a normalized alert")
        alert_id = alert["id"]
        link = self.db.query_one("SELECT ticket_id FROM alert_ticket_links WHERE alert_id = ?", (alert_id,))
        ticket_id = link["ticket_id"] if link else None
        benign_event = {"schema_version": "1", "event_id": "wazuh-known-benign", "source": "wazuh",
                        "occurred_at": utc_now(), "correlation_id": "endpoint-benign-baseline",
                        "idempotency_key": "wazuh-endpoint-benign-baseline",
                        "payload": {"rule_id": "lab-baseline", "severity": "informational", "device_id": device_id, "benign": True}}
        self.ingest_event(benign_event, analyst)
        change_id = self.create_change(change_type="containment", title="Isolate MER-SRV-001",
                                       requester=analyst, target_id=device_id, risk="high",
                                       idempotency_key=f"contain-{fingerprint}", correlation_id=correlation)
        denied = False
        try:
            self.execute_containment(change_id, analyst)
        except AuthorizationError:
            denied = True
        self_denied = False
        try:
            self.approve_change(change_id, analyst, "self approval attempt")
        except AuthorizationError:
            self_denied = True
        self.approve_change(change_id, approver, "approved after analyst triage")
        action_id = self.execute_containment(change_id, analyst)
        self.db.execute("UPDATE alerts SET disposition = 'contained' WHERE id = ?", (alert_id,))
        containment_evidence = self.db.query_one(
            "SELECT id FROM evidence WHERE subject_type = 'change' AND subject_id = ? AND kind = 'containment-output' ORDER BY created_at DESC",
            (change_id,))
        if ticket_id:
            self.close_ticket(ticket_id, analyst,
                              evidence_id=containment_evidence["id"] if containment_evidence else None,
                              closed_reason="verified containment evidence", correlation_id=correlation)
        self.audit(analyst, "incident_close", "success", target_type="ticket", target_id=ticket_id,
                   correlation_id=correlation, details={"alert_id": alert_id, "action_id": action_id})
        return {"scenario": "suspicious-endpoint", "alert_id": alert_id, "ticket_id": ticket_id,
                "change_id": change_id, "containment_action_id": action_id, "approval_denial_tested": denied,
                "self_approval_denial_tested": self_denied, "benign_alerts_measured": 1}

    def run_vulnerability(self) -> dict[str, Any]:
        analyst = self.actor("carol.analyst")
        approver = self.actor("diana.approver")
        correlation = "vuln-cve-2024-lab01-mer-lt-002"
        fingerprint = _fingerprint("CVE-2024-LAB01", "MER-LT-002")
        existing_vulnerability = self.db.query_one("SELECT * FROM vulnerabilities WHERE fingerprint = ?", (fingerprint,))
        if existing_vulnerability:
            existing_ticket = self.db.query_one("SELECT * FROM tickets WHERE fingerprint = ?", (_fingerprint("vulnerability", fingerprint),))
            existing_change = self.db.query_one("SELECT * FROM changes WHERE idempotency_key = ?", (f"patch-{fingerprint}",))
            evidence = self.db.query_one("SELECT id FROM evidence WHERE subject_id = ? ORDER BY created_at DESC", (existing_vulnerability["id"],))
            return {"scenario": "vulnerability", "vulnerability_id": existing_vulnerability["id"],
                    "ticket_id": existing_ticket["id"] if existing_ticket else None,
                    "change_id": existing_change["id"] if existing_change else None,
                    "before_scan": existing_vulnerability["first_seen_scan_id"],
                    "after_scan": existing_vulnerability["last_seen_scan_id"],
                    "evidence_id": evidence["id"] if evidence else None, "idempotent_replay": True}
        scan_id = _id()
        sbom = {"subject": "fixture/vulnerable-app:1.0", "packages": [{"name": "openssl", "version": "1.1.1", "cve": "CVE-2024-LAB01"}]}
        sbom_hash = sha256(json_text(sbom).encode()).hexdigest()
        self.db.execute(
            """INSERT INTO scans
            (id, scanner, scanner_version, database_version, subject,
             sbom_sha256, findings_count, payload, created_at)
            VALUES (?, 'grype', '0.112.0-compatible-fixture', 'frozen-lab-db-2026-01', ?, ?, 1, ?, ?)""",
            (scan_id, sbom["subject"], sbom_hash, json_text(sbom), utc_now()),
        )
        vuln_id = _id()
        self.db.execute(
            """INSERT INTO vulnerabilities
            (id, fingerprint, cve, package_name, installed_version,
             fixed_version, severity, asset_id, status, first_seen_scan_id,
             last_seen_scan_id, created_at, updated_at)
            VALUES (?, ?, 'CVE-2024-LAB01', 'openssl', '1.1.1', '3.0.0', 'high',
                    'device-laptop-002', 'open', ?, ?, ?, ?)""",
            (vuln_id, fingerprint, scan_id, scan_id, utc_now(), utc_now()),
        )
        ticket_id, _ = self.create_ticket(fingerprint=_fingerprint("vulnerability", fingerprint),
                                           title="Remediate CVE-2024-LAB01 on MER-LT-002", category="vulnerability",
                                           priority="high", requester=analyst, correlation_id=correlation)
        change_id = self.create_change(change_type="patch", title="Patch openssl on MER-LT-002",
                                       requester=analyst, target_id="device-laptop-002", risk="medium",
                                       idempotency_key=f"patch-{fingerprint}", correlation_id=correlation)
        self.approve_change(change_id, approver, "approved vulnerability remediation")
        self.db.execute("UPDATE devices SET patch_state = 'current', updated_at = ? WHERE id = 'device-laptop-002'", (utc_now(),))
        rescan_id = _id()
        self.db.execute(
            """INSERT INTO scans
            (id, scanner, scanner_version, database_version, subject,
             sbom_sha256, findings_count, payload, created_at)
            VALUES (?, 'grype', '0.112.0-compatible-fixture', 'frozen-lab-db-2026-01', ?, ?, 0, ?, ?)""",
            (rescan_id, sbom["subject"], sha256(json_text({"subject": sbom["subject"], "packages": [{"name": "openssl", "version": "3.0.0"}]}).encode()).hexdigest(), json_text({"findings": []}), utc_now()),
        )
        self.db.execute("UPDATE vulnerabilities SET status = 'remediated', last_seen_scan_id = ?, updated_at = ? WHERE id = ?", (rescan_id, utc_now(), vuln_id))
        evidence_id = capture(self.db, kind="vulnerability-rescan", subject_type="vulnerability", subject_id=vuln_id,
                              content={"before_scan": scan_id, "after_scan": rescan_id, "findings_after": 0, "sbom_sha256": sbom_hash},
                              producer="grype", source_version="0.112.0-compatible-fixture", correlation_id=correlation)
        verify(self.db, evidence_id, verifier=approver.username)
        self.close_ticket(ticket_id, analyst, evidence_id=evidence_id,
                          closed_reason="verified rescan evidence", correlation_id=correlation)
        return {"scenario": "vulnerability", "vulnerability_id": vuln_id, "ticket_id": ticket_id,
                "change_id": change_id, "before_scan": scan_id, "after_scan": rescan_id, "evidence_id": evidence_id}

    def ingest_scan(self, payload: dict[str, Any], *, actor: Actor | None = None,
                    correlation_id: str = "scanner-ingest", source_event_id: str | None = None) -> str:
        """Normalize a Grype JSON result and open idempotent remediation work."""
        source = payload.get("source", {}) if isinstance(payload.get("source"), dict) else {}
        target = source.get("target", {}) if isinstance(source.get("target"), dict) else {}
        subject = str(payload.get("subject") or target.get("userInput") or "unknown-subject")
        descriptor = payload.get("descriptor", {}) if isinstance(payload.get("descriptor"), dict) else {}
        db_meta = payload.get("db", {}) if isinstance(payload.get("db"), dict) else {}
        scanner_version = str(payload.get("scanner_version") or descriptor.get("version") or "grype-unknown")
        database_version = str(payload.get("database_version") or db_meta.get("built") or db_meta.get("status") or "unknown")
        sbom_hash = str(payload.get("sbom_sha256") or sha256(json_text(payload.get("sbom", payload)).encode()).hexdigest())
        matches = payload.get("matches", []) if isinstance(payload.get("matches"), list) else payload.get("findings", [])
        scan_id = _id()
        self.db.execute(
            """INSERT INTO scans
            (id, scanner, scanner_version, database_version, subject, sbom_sha256,
             findings_count, payload, created_at)
            VALUES (?, 'grype', ?, ?, ?, ?, ?, ?, ?)""",
            (scan_id, scanner_version, database_version, subject, sbom_hash, len(matches), json_text(payload), utc_now()),
        )
        requester = actor or self.actor("carol.analyst")
        for match in matches:
            vulnerability = match.get("vulnerability", {}) if isinstance(match, dict) else {}
            artifact = match.get("artifact", {}) if isinstance(match, dict) else {}
            fix = vulnerability.get("fix", {}) if isinstance(vulnerability.get("fix"), dict) else {}
            cve = str(vulnerability.get("id") or match.get("cve") or "unknown-vulnerability")
            package = str(artifact.get("name") or match.get("package_name") or "unknown-package")
            installed = str(artifact.get("version") or match.get("installed_version") or "unknown")
            fixed_versions = fix.get("versions", []) if isinstance(fix.get("versions"), list) else []
            fixed = str(fixed_versions[0] if fixed_versions else match.get("fixed_version") or "unknown")
            severity = str(vulnerability.get("severity") or match.get("severity") or "unknown").lower()
            asset_id = str(payload.get("asset_id") or payload.get("device_id") or subject)
            fingerprint = _fingerprint(cve, package, installed, asset_id)
            existing = self.db.query_one("SELECT * FROM vulnerabilities WHERE fingerprint = ?", (fingerprint,))
            if existing:
                self.db.execute("UPDATE vulnerabilities SET last_seen_scan_id = ?, updated_at = ? WHERE id = ?", (scan_id, utc_now(), existing["id"]))
                continue
            vulnerability_id = _id()
            self.db.execute(
                """INSERT INTO vulnerabilities
                (id, fingerprint, cve, package_name, installed_version, fixed_version,
                 severity, asset_id, status, first_seen_scan_id, last_seen_scan_id,
                 created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)""",
                (vulnerability_id, fingerprint, cve, package, installed, fixed, severity, asset_id,
                 scan_id, scan_id, utc_now(), utc_now()),
            )
            ticket_id, _ = self.create_ticket(
                fingerprint=_fingerprint("vulnerability", fingerprint),
                title=f"Remediate {cve} in {package} on {asset_id}", category="vulnerability",
                priority="critical" if severity == "critical" else "high" if severity in {"high", "medium"} else "medium",
                requester=requester, correlation_id=correlation_id, source_event_id=source_event_id,
            )
            self._effect(source_event_id, "vulnerability", vulnerability_id) if source_event_id else None
            self._effect(source_event_id, "ticket", ticket_id) if source_event_id else None
        return scan_id

    def create_access_review(self, name: str, owner: Actor, *, due_at: str | None = None) -> str:
        self.policy_check("create_access_review", owner, target_type="access_review", target_id=name)
        review_id = _id()
        due = due_at or (datetime.now(timezone.utc) + timedelta(days=30)).replace(microsecond=0).isoformat()
        self.db.execute("INSERT INTO access_reviews (id, name, status, due_at, owner_user_id, created_at, updated_at) VALUES (?, ?, 'open', ?, ?, ?, ?)",
                        (review_id, name, due, owner.id, utc_now(), utc_now()))
        users = self.db.query_all("SELECT id, roles FROM users WHERE status = 'active'")
        for user in users:
            for role in parse_json(user["roles"]):
                self.db.execute("INSERT INTO access_review_items (id, review_id, user_id, entitlement, decision) VALUES (?, ?, ?, ?, 'pending')",
                                (_id(), review_id, user["id"], role))
        self.audit(owner, "access_review_create", "success", target_type="access_review", target_id=review_id,
                   details={"items": len(users)})
        return review_id

    def decide_access_review(self, item_id: str, reviewer: Actor, decision: str, reason: str) -> None:
        item = self.db.query_one("SELECT * FROM access_review_items WHERE id = ?", (item_id,))
        if item is None:
            raise KeyError(item_id)
        self.policy_check("decide_access_review", reviewer, target={"subject_user_id": item["user_id"]},
                          target_type="access_review_item", target_id=item_id)
        if decision not in {"approved", "revoked", "deferred"}:
            raise ValueError("access review decision must be approved, revoked, or deferred")
        self.db.execute("UPDATE access_review_items SET decision = ?, reviewer_user_id = ?, reason = ?, decided_at = ? WHERE id = ?",
                        (decision, reviewer.id, reason, utc_now(), item_id))
        if decision == "revoked":
            user = self.db.query_one("SELECT roles FROM users WHERE id = ?", (item["user_id"],))
            roles = [role for role in parse_json(user["roles"]) if role != item["entitlement"]] if user else []
            self.db.execute("UPDATE users SET roles = ?, updated_at = ? WHERE id = ?", (json_text(roles), utc_now(), item["user_id"]))
        self.audit(reviewer, "access_review_decide", "success", target_type="access_review_item", target_id=item_id,
                   details={"decision": decision, "reason": reason})

    def request_break_glass(self, actor: Actor, reason: str, *, ttl_minutes: int = 30) -> str:
        self.policy_check("request_break_glass", actor, target_type="break_glass", target_id=actor.id)
        session_id = _id()
        expires = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).replace(microsecond=0).isoformat()
        self.db.execute("INSERT INTO break_glass_sessions (id, user_id, reason, status, expires_at, created_at) VALUES (?, ?, ?, 'pending', ?, ?)",
                        (session_id, actor.id, reason, expires, utc_now()))
        self.audit(actor, "break_glass_request", "success", target_type="break_glass", target_id=session_id,
                   details={"expires_at": expires})
        return session_id

    def approve_break_glass(self, session_id: str, approver: Actor) -> None:
        session = self.db.query_one("SELECT * FROM break_glass_sessions WHERE id = ?", (session_id,))
        if session is None:
            raise KeyError(session_id)
        self.policy_check("approve_change", approver, target={"requester_user_id": session["user_id"]},
                          target_type="break_glass", target_id=session_id)
        if session["expires_at"] <= utc_now():
            raise AuthorizationError("break-glass request has expired")
        self.db.execute("UPDATE break_glass_sessions SET status = 'active', approved_by = ? WHERE id = ?", (approver.id, session_id))
        self.audit(approver, "break_glass_approve", "success", target_type="break_glass", target_id=session_id)

    def verify_audit_chain(self) -> dict[str, Any]:
        rows = self.db.query_all("SELECT * FROM audit_events ORDER BY created_at, id")
        previous = "GENESIS"
        failures = []
        for row in rows:
            body = json_text({
                "id": row["id"], "actor_user_id": row["actor_user_id"], "action": row["action"],
                "outcome": row["outcome"], "target_type": row["target_type"], "target_id": row["target_id"],
                "correlation_id": row["correlation_id"], "details": parse_json(row["details"]),
                "prev_hash": previous, "policy_version": row.get("policy_version") or POLICY_VERSION,
            })
            actual = sha256(body.encode()).hexdigest()
            if row.get("prev_hash") != previous or row.get("record_hash") != actual:
                failures.append(row["id"])
            previous = row.get("record_hash") or ""
        return {"status": "valid" if not failures else "invalid", "records": len(rows), "failures": failures}

    def metrics(self) -> dict[str, Any]:
        total_alerts = self.db.query_one("SELECT COUNT(*) AS count FROM alerts")["count"]
        benign = self.db.query_one("SELECT COUNT(*) AS count FROM alerts WHERE benign = 1")["count"]
        return {
            "events": self.db.query_one("SELECT COUNT(*) AS count FROM events")["count"],
            "processed_events": self.db.query_one("SELECT COUNT(*) AS count FROM events WHERE status = 'processed'")["count"],
            "dead_letter_events": self.db.query_one("SELECT COUNT(*) AS count FROM events WHERE status = 'dead_letter'")["count"],
            "tickets": self.db.query_one("SELECT COUNT(*) AS count FROM tickets")["count"],
            "alerts": total_alerts,
            "benign_alerts": benign,
            "synthetic_benign_rate": benign / total_alerts if total_alerts else 0.0,
            "policy_denials": self.db.query_one("SELECT COUNT(*) AS count FROM policy_decisions WHERE decision = 'deny'")["count"],
            "verified_evidence": self.db.query_one("SELECT COUNT(*) AS count FROM evidence WHERE status = 'verified'")["count"],
            "audit_chain": self.verify_audit_chain()["status"],
        }

    def trace(self, correlation_id: str) -> dict[str, Any]:
        return {
            "correlation_id": correlation_id,
            "events": self.db.query_all("SELECT * FROM events WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "tickets": self.db.query_all("SELECT * FROM tickets WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "changes": self.db.query_all("SELECT * FROM changes WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "alerts": self.db.query_all("SELECT * FROM alerts WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "approvals": self.db.query_all("SELECT a.* FROM approvals a JOIN changes c ON c.id = a.change_id WHERE c.correlation_id = ? ORDER BY a.created_at", (correlation_id,)),
            "evidence": self.db.query_all("SELECT * FROM evidence WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "policy_decisions": self.db.query_all("SELECT * FROM policy_decisions WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "audit": self.db.query_all("SELECT * FROM audit_events WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
        }
