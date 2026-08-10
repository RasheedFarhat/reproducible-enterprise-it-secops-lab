"""Offline verification suite used by make verify and CI."""

from __future__ import annotations

import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .db import Database, utc_now
from .drift import check
from .evidence import capture, verify
from .policy import AuthorizationError
from .workflows import LabService


def assert_true(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_all(db: Database | None = None) -> int:
    db = db or Database("sqlite:///:memory:")
    lab = LabService(db)
    lab.seed()
    jml = lab.run_joiner_mover_leaver()
    endpoint = lab.run_suspicious_endpoint()
    vuln = lab.run_vulnerability()

    assert_true(jml["final_user_status"] == "disabled", "JML did not complete offboarding")
    assert_true(endpoint["approval_denial_tested"], "containment bypass was not tested")
    assert_true(db.query_one("SELECT status FROM devices WHERE id = 'device-server-001'")["status"] == "isolated", "device was not contained")
    assert_true(db.query_one("SELECT status FROM vulnerabilities WHERE id = ?", (vuln["vulnerability_id"],))["status"] == "remediated", "vulnerability was not remediated")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM alert_ticket_links")["count"] == 1, "alert-to-ticket link is not unique")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM alerts WHERE benign = 1")["count"] >= 1, "benign baseline was not measured")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM alert_ticket_links WHERE alert_id IN (SELECT id FROM alerts WHERE benign = 1)")["count"] == 0, "benign baseline created an incident ticket")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM tickets")["count"] == 3, "unexpected duplicate ticket count")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM audit_events WHERE outcome = 'denied'")["count"] >= 1, "denial event was not audited")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM events WHERE status = 'processed'")["count"] >= 2, "events were not dispatched")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM outbox_jobs WHERE status = 'complete'")["count"] >= 2, "outbox jobs were not completed")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM policy_decisions WHERE decision = 'deny'")["count"] >= 2, "policy denials were not recorded")

    event = {"schema_version": "1", "event_id": "duplicate-test", "source": "test", "occurred_at": utc_now(),
             "correlation_id": "duplicate-correlation", "idempotency_key": "duplicate-test", "payload": {"ok": True}}
    first = lab.ingest_event(event)
    second = lab.ingest_event(event)
    assert_true(not first["duplicate"] and second["duplicate"], "duplicate event was not idempotent")
    before_tickets = db.query_one("SELECT COUNT(*) AS count FROM tickets")["count"]
    wazuh_replay = {"schema_version": "1", "event_id": "wazuh-known-suspicious", "source": "wazuh",
                    "occurred_at": utc_now(), "correlation_id": "endpoint-known-suspicious",
                    "idempotency_key": "wazuh-endpoint-known-suspicious",
                    "payload": {"rule_id": "lab-100101", "severity": "high", "device_id": "device-server-001"}}
    replay_result = lab.ingest_event(wazuh_replay, lab.actor("carol.analyst"))
    assert_true(replay_result["duplicate"], "duplicate Wazuh event was accepted as new")
    assert_true(db.query_one("SELECT COUNT(*) AS count FROM tickets")["count"] == before_tickets, "duplicate Wazuh event created another ticket")

    evidence_id = capture(db, kind="stale-fixture", subject_type="test", subject_id="stale", content={"x": 1},
                          producer="verify", source_version="1", correlation_id="stale", ttl_minutes=-1)
    valid, reason = verify(db, evidence_id, verifier="verify")
    assert_true(not valid and "stale" in reason, "stale evidence became verified")

    tamper_id = capture(db, kind="tamper-fixture", subject_type="test", subject_id="tamper", content={"x": 1},
                        producer="verify", source_version="1", correlation_id="tamper")
    db.execute("UPDATE evidence SET content = ? WHERE id = ?", ('{"x":2}', tamper_id))
    valid, reason = verify(db, tamper_id, verifier="verify")
    assert_true(not valid and "hash mismatch" in reason, "tampered evidence was accepted")

    employee = lab.actor("erin.employee")
    privileged_denied = False
    try:
        lab.assign_roles("employee-erin", ["lab_admin"], employee)
    except AuthorizationError:
        privileged_denied = True
    assert_true(privileged_denied, "unauthorized user assigned a privileged role")
    mfa_denied = False
    lab.db.execute("INSERT INTO users (id, username, email, display_name, department, roles, status, mfa_enrolled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'requested', 0, ?, ?)",
                   ("no-mfa-user", "no.mfa", "no.mfa@meridian.test", "No MFA", "Finance", '["employee"]', utc_now(), utc_now()))
    try:
        lab.activate_user("no-mfa-user", lab.actor("alice.manager"))
    except AuthorizationError:
        mfa_denied = True
    assert_true(mfa_denied, "identity activated without MFA")
    unapproved_change = lab.create_change(change_type="containment", title="Unapproved isolation", requester=employee,
                                          target_id="device-server-001", risk="high", idempotency_key="unapproved-test", correlation_id="policy-test")
    denied = False
    try:
        lab.execute_containment(unapproved_change, employee)
    except AuthorizationError:
        denied = True
    assert_true(denied, "unauthorized user executed containment")

    review_id = lab.create_access_review("quarterly-privileged-access", lab.actor("eve.auditor"))
    review_item = db.query_one("SELECT * FROM access_review_items WHERE review_id = ? LIMIT 1", (review_id,))
    assert_true(review_item is not None, "access review was not populated")
    lab.decide_access_review(review_item["id"], lab.actor("eve.auditor"), "approved", "fixture review")
    session_id = lab.request_break_glass(lab.actor("carol.analyst"), "synthetic incident response test")
    lab.approve_break_glass(session_id, lab.actor("diana.approver"))
    assert_true(db.query_one("SELECT status FROM break_glass_sessions WHERE id = ?", (session_id,))["status"] == "active", "break-glass approval failed")
    assert_true(lab.verify_audit_chain()["status"] == "valid", "audit hash chain is invalid")
    assert_true(lab.metrics()["audit_chain"] == "valid", "metrics did not report a valid audit chain")

    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "policy.txt"
        config.write_text("allow=reviewed\n")
        assert_true(check(db, [str(config)], name="verification-config")["status"] == "baseline_created",
                    "configuration drift baseline was not created")
        assert_true(check(db, [str(config)], name="verification-config")["status"] == "clean",
                    "unchanged configuration was reported as drift")
        config.write_text("allow=unreviewed\n")
        assert_true(check(db, [str(config)], name="verification-config")["status"] == "drift",
                    "configuration drift was not detected")

    print("offline verification: PASS")
    print("scenarios: joiner-mover-leaver, suspicious-endpoint, vulnerability, access-review, break-glass")
    print("invariants: RBAC denial, MFA gate, approval gate, idempotency, stale/tampered evidence, traceability, audit chain")
    return 0
