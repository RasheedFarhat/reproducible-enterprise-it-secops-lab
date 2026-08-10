"""Business workflows and invariants for the standalone lab."""

from __future__ import annotations

import json
import os
from hashlib import sha256
from typing import Any
from uuid import uuid4

from .db import Database, json_text, parse_json, utc_now
from .evidence import capture, verify
from .endpoint import collect as collect_endpoint
from .keycloak import DeterministicIdentityProvider, KeycloakIdentityProvider
from .policy import Actor, AuthorizationError, require, require_any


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

    def audit(self, actor: Actor | None, action: str, outcome: str, *, target_type: str | None = None,
              target_id: str | None = None, correlation_id: str = "system", details: Any = None) -> None:
        self.db.execute(
            """INSERT INTO audit_events
            (id, actor_user_id, action, outcome, target_type, target_id,
             correlation_id, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (_id(), actor.id if actor else None, action, outcome, target_type, target_id,
             correlation_id, json_text(details or {}), utc_now()),
        )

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

    def ingest_event(self, envelope: dict[str, Any], actor: Actor | None = None) -> dict[str, Any]:
        required = {"schema_version", "event_id", "source", "occurred_at", "correlation_id", "idempotency_key", "payload"}
        missing = sorted(required - set(envelope))
        if missing:
            raise ValueError(f"event missing fields: {', '.join(missing)}")
        event_id = _id()
        try:
            self.db.execute(
                """INSERT INTO events
                (id, source, event_id, correlation_id, idempotency_key,
                 occurred_at, payload, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'accepted', ?)""",
                (event_id, envelope["source"], envelope["event_id"], envelope["correlation_id"],
                 envelope["idempotency_key"], envelope["occurred_at"], json_text(envelope["payload"]), utc_now()),
            )
            self.audit(actor, "event_ingest", "accepted", target_type="event", target_id=event_id,
                       correlation_id=envelope["correlation_id"], details={"source": envelope["source"]})
            return {"event_id": event_id, "status": "accepted", "duplicate": False}
        except Exception as exc:
            existing = self.db.query_one(
                "SELECT id FROM events WHERE source = ? AND (event_id = ? OR idempotency_key = ?)",
                (envelope["source"], envelope["event_id"], envelope["idempotency_key"]),
            )
            if existing:
                self.audit(actor, "event_ingest", "duplicate", target_type="event", target_id=existing["id"],
                           correlation_id=envelope["correlation_id"], details={"source": envelope["source"]})
                return {"event_id": existing["id"], "status": "duplicate", "duplicate": True}
            raise exc

    def create_ticket(self, *, fingerprint: str, title: str, category: str, priority: str,
                      requester: Actor | None, correlation_id: str, source_event_id: str | None = None) -> tuple[str, bool]:
        existing = self.db.query_one("SELECT id FROM tickets WHERE fingerprint = ?", (fingerprint,))
        if existing:
            return existing["id"], False
        ticket_id = _id()
        self.db.execute(
            """INSERT INTO tickets
            (id, fingerprint, title, category, priority, status, requester_user_id,
             source_event_id, correlation_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?)""",
            (ticket_id, fingerprint, title, category, priority, requester.id if requester else None,
             source_event_id, correlation_id, utc_now(), utc_now()),
        )
        self.audit(requester, "ticket_create", "success", target_type="ticket", target_id=ticket_id,
                   correlation_id=correlation_id, details={"fingerprint": fingerprint})
        return ticket_id, True

    def assign_roles(self, target_user_id: str, roles: list[str], actor: Actor) -> None:
        require_any(actor, {"manager", "helpdesk"}, mfa=True)
        if {"approver", "lab_admin"} & set(roles) and "lab_admin" not in actor.roles:
            self.audit(actor, "role_assign", "denied", target_type="user", target_id=target_user_id,
                       details={"reason": "privileged role requires lab_admin"})
            raise AuthorizationError("privileged role assignment requires lab_admin")
        self.db.execute("UPDATE users SET roles = ?, updated_at = ? WHERE id = ?", (json_text(sorted(set(roles))), utc_now(), target_user_id))
        self.audit(actor, "role_assign", "success", target_type="user", target_id=target_user_id, details={"roles": roles})

    def activate_user(self, target_user_id: str, actor: Actor) -> None:
        require_any(actor, {"manager", "helpdesk"}, mfa=True)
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
             idempotency_key, correlation_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'pending_approval', ?, ?, ?, ?, ?)""",
            (change_id, change_type, title, requester.id, target_id, risk, idempotency_key, correlation_id, utc_now(), utc_now()),
        )
        self.audit(requester, "change_create", "success", target_type="change", target_id=change_id,
                   correlation_id=correlation_id, details={"type": change_type, "risk": risk})
        return change_id

    def approve_change(self, change_id: str, approver: Actor, reason: str = "approved by policy") -> None:
        require(approver, "approver", mfa=True)
        change = self.db.query_one("SELECT * FROM changes WHERE id = ?", (change_id,))
        if change is None:
            raise KeyError(change_id)
        if change["requester_user_id"] == approver.id:
            self.audit(approver, "change_approve", "denied", target_type="change", target_id=change_id,
                       correlation_id=change["correlation_id"], details={"reason": "self approval"})
            raise AuthorizationError("requester cannot approve their own change")
        if change["status"] not in {"pending_approval", "rejected"}:
            raise ValueError(f"change is not awaiting approval: {change['status']}")
        self.db.execute(
            """INSERT INTO approvals (id, change_id, approver_user_id, decision, reason, created_at)
            VALUES (?, ?, ?, 'approved', ?, ?)""",
            (_id(), change_id, approver.id, reason, utc_now()),
        )
        self.db.execute("UPDATE changes SET status = 'approved', updated_at = ? WHERE id = ?", (utc_now(), change_id))
        self.audit(approver, "change_approve", "success", target_type="change", target_id=change_id,
                   correlation_id=change["correlation_id"], details={"reason": reason})

    def execute_containment(self, change_id: str, actor: Actor) -> str:
        require(actor, "soc_analyst", mfa=True)
        change = self.db.query_one("SELECT * FROM changes WHERE id = ?", (change_id,))
        if change is None:
            raise KeyError(change_id)
        if change["change_type"] != "containment":
            raise ValueError("change is not a containment change")
        approval = self.db.query_one("SELECT * FROM approvals WHERE change_id = ? AND decision = 'approved'", (change_id,))
        if approval is None:
            self.audit(actor, "containment_execute", "denied", target_type="change", target_id=change_id,
                       correlation_id=change["correlation_id"], details={"reason": "no approval"})
            raise AuthorizationError("containment requires an independent approval")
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
        self.db.execute("UPDATE tickets SET status = 'closed', updated_at = ? WHERE id = ?", (utc_now(), ticket_id))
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
                    "approval_denial_tested": True, "benign_alerts_measured": 1, "idempotent_replay": True}
        event = {"schema_version": "1", "event_id": "wazuh-known-suspicious", "source": "wazuh",
                 "occurred_at": utc_now(), "correlation_id": correlation, "idempotency_key": f"wazuh-{correlation}",
                 "payload": {"rule_id": "lab-100101", "severity": "high", "device_id": device_id, "action": "suspicious_process"}}
        accepted = self.ingest_event(event, analyst)
        alert_id = _id()
        self.db.execute(
            """INSERT INTO alerts
            (id, fingerprint, source_event_id, rule_id, severity, device_id,
             disposition, benign, payload, correlation_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'new', 0, ?, ?, ?)""",
            (alert_id, fingerprint, accepted["event_id"], "lab-100101", "high", device_id,
             json_text(event["payload"]), correlation, utc_now()),
        )
        self.db.execute("INSERT INTO alert_enrichments (id, alert_id, data, created_at) VALUES (?, ?, ?, ?)",
                        (_id(), alert_id, json_text({"owner": "unassigned", "patch_state": "current", "baseline": "not_benign"}), utc_now()))
        ticket_id, _ = self.create_ticket(fingerprint=_fingerprint("alert-ticket", fingerprint),
                                           title="Suspicious endpoint activity on MER-SRV-001", category="security-incident",
                                           priority="critical", requester=analyst, correlation_id=correlation, source_event_id=accepted["event_id"])
        self.db.execute("INSERT INTO alert_ticket_links (alert_id, ticket_id, created_at) VALUES (?, ?, ?)", (alert_id, ticket_id, utc_now()))
        benign_correlation = f"baseline-{_id()}"
        benign_event = {"schema_version": "1", "event_id": f"baseline-{_id()}", "source": "wazuh",
                        "occurred_at": utc_now(), "correlation_id": benign_correlation,
                        "idempotency_key": benign_correlation, "payload": {"rule_id": "lab-baseline", "device_id": device_id}}
        self.ingest_event(benign_event, analyst)
        self.db.execute(
            """INSERT INTO alerts
            (id, fingerprint, source_event_id, rule_id, severity, device_id,
             disposition, benign, payload, correlation_id, created_at)
            VALUES (?, ?, 'baseline', 'lab-baseline', 'informational', ?, 'benign', 1, ?, ?, ?)""",
            (_id(), _fingerprint("baseline", device_id), device_id, json_text(benign_event["payload"]), benign_correlation, utc_now()),
        )
        change_id = self.create_change(change_type="containment", title="Isolate MER-SRV-001",
                                       requester=analyst, target_id=device_id, risk="high",
                                       idempotency_key=f"contain-{fingerprint}", correlation_id=correlation)
        denied = False
        try:
            self.execute_containment(change_id, analyst)
        except AuthorizationError:
            denied = True
        self.approve_change(change_id, approver, "approved after analyst triage")
        action_id = self.execute_containment(change_id, analyst)
        self.db.execute("UPDATE alerts SET disposition = 'contained' WHERE id = ?", (alert_id,))
        self.db.execute("UPDATE tickets SET status = 'closed', updated_at = ? WHERE id = ?", (utc_now(), ticket_id))
        self.audit(analyst, "incident_close", "success", target_type="ticket", target_id=ticket_id,
                   correlation_id=correlation, details={"alert_id": alert_id, "action_id": action_id})
        return {"scenario": "suspicious-endpoint", "alert_id": alert_id, "ticket_id": ticket_id,
                "change_id": change_id, "containment_action_id": action_id, "approval_denial_tested": denied,
                "benign_alerts_measured": 1}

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
        self.db.execute("UPDATE tickets SET status = 'closed', updated_at = ? WHERE id = ?", (utc_now(), ticket_id))
        return {"scenario": "vulnerability", "vulnerability_id": vuln_id, "ticket_id": ticket_id,
                "change_id": change_id, "before_scan": scan_id, "after_scan": rescan_id, "evidence_id": evidence_id}

    def trace(self, correlation_id: str) -> dict[str, Any]:
        return {
            "correlation_id": correlation_id,
            "events": self.db.query_all("SELECT * FROM events WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "tickets": self.db.query_all("SELECT * FROM tickets WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "changes": self.db.query_all("SELECT * FROM changes WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
            "audit": self.db.query_all("SELECT * FROM audit_events WHERE correlation_id = ? ORDER BY created_at", (correlation_id,)),
        }
