"""Offline verification suite used by make verify and CI."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from .db import Database, utc_now
from .evidence import capture, verify
from .policy import AuthorizationError
from .workflows import LabService


def assert_true(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_all() -> int:
    db = Database("sqlite:///:memory:")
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

    event = {"schema_version": "1", "event_id": "duplicate-test", "source": "test", "occurred_at": utc_now(),
             "correlation_id": "duplicate-correlation", "idempotency_key": "duplicate-test", "payload": {"ok": True}}
    first = lab.ingest_event(event)
    second = lab.ingest_event(event)
    assert_true(not first["duplicate"] and second["duplicate"], "duplicate event was not idempotent")

    evidence_id = capture(db, kind="stale-fixture", subject_type="test", subject_id="stale", content={"x": 1},
                          producer="verify", source_version="1", correlation_id="stale", ttl_minutes=-1)
    valid, reason = verify(db, evidence_id, verifier="verify")
    assert_true(not valid and "stale" in reason, "stale evidence became verified")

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

    print("offline verification: PASS")
    print("scenarios: joiner-mover-leaver, suspicious-endpoint, vulnerability")
    print("invariants: RBAC denial, approval gate, idempotency, stale evidence, traceability")
    return 0
