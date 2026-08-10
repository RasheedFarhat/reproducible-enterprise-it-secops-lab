"""Deterministic synthetic corpus for measuring pipeline behaviour at volume.

Three scenarios prove that the control plane works.  They do not show how it
behaves across hundreds of events, and a rate quoted from a three-event run is
not a rate.  This module generates a reproducible corpus, pushes it through the
real ingest path, and reports what actually happened.

Everything here is synthetic.  The generator is seeded, so a given
``(seed, count)`` pair always produces the same corpus and therefore the same
numbers; ``docs/MEASUREMENTS.md`` records the output of the default run and
``tests/test_corpus.py`` asserts the invariants that must hold at any volume.

The corpus deliberately includes material the pipeline should reject: exact
duplicate envelopes, events for devices that do not exist, and malformed
payloads.  A corpus of only well-formed input measures nothing.
"""

from __future__ import annotations

import random
import time
from functools import partial
from typing import Any, Callable

from .db import Database, parse_json, utc_now
from .policy import STRUCTURAL_DENIALS, AuthorizationError
from .workflows import LabService


DEFAULT_SEED = 20260810
DEFAULT_COUNT = 600

DEVICES = ["device-laptop-001", "device-server-001", "device-laptop-002"]

SUSPICIOUS_RULES = [
    ("lab-100101", "critical", "credential dumping attempt"),
    ("lab-100102", "high", "unexpected outbound transfer"),
    ("lab-100103", "high", "privilege escalation attempt"),
    ("lab-100104", "critical", "defence evasion attempt"),
]

BENIGN_RULES = [
    ("lab-baseline", "informational", "scheduled maintenance window"),
    ("lab-200201", "informational", "routine agent heartbeat"),
    ("lab-200202", "low", "expected admin session"),
]


def generate(count: int = DEFAULT_COUNT, seed: int = DEFAULT_SEED) -> list[dict[str, Any]]:
    """Build a reproducible list of event envelopes.

    The mix is roughly 55% benign endpoint noise, 20% suspicious alerts, 15%
    device posture snapshots, and 10% input the pipeline should refuse.
    """
    rng = random.Random(seed)
    envelopes: list[dict[str, Any]] = []
    minute = 0

    def stamp() -> str:
        nonlocal minute
        minute += 1
        hours, minutes = divmod(minute, 60)
        return f"2026-08-10T{hours % 24:02d}:{minutes:02d}:00Z"

    for index in range(count):
        roll = rng.random()
        device = rng.choice(DEVICES)
        if roll < 0.55:
            rule_id, severity, note = rng.choice(BENIGN_RULES)
            correlation = f"corpus-benign-{index:04d}"
            envelopes.append({
                "schema_version": "1", "event_id": f"corpus-wazuh-{index:04d}", "source": "wazuh",
                "occurred_at": stamp(), "correlation_id": correlation,
                "idempotency_key": f"corpus-wazuh-{index:04d}",
                "payload": {"rule_id": rule_id, "severity": severity, "device_id": device,
                            "note": note, "benign": True},
            })
        elif roll < 0.75:
            rule_id, severity, note = rng.choice(SUSPICIOUS_RULES)
            correlation = f"corpus-alert-{index:04d}"
            envelopes.append({
                "schema_version": "1", "event_id": f"corpus-wazuh-{index:04d}", "source": "wazuh",
                "occurred_at": stamp(), "correlation_id": correlation,
                "idempotency_key": f"corpus-wazuh-{index:04d}",
                "payload": {"rule_id": rule_id, "severity": severity, "device_id": device, "note": note},
            })
        elif roll < 0.90:
            envelopes.append({
                "schema_version": "1", "event_id": f"corpus-endpoint-{index:04d}", "source": "endpoint-agent",
                "occurred_at": stamp(), "correlation_id": f"corpus-posture-{index:04d}",
                "idempotency_key": f"corpus-endpoint-{index:04d}",
                "payload": {"device_id": device,
                            "patch_state": rng.choice(["current", "needs_patch"]),
                            "posture": rng.choice(["healthy", "healthy", "stale"])},
            })
        else:
            # Input the pipeline is expected to refuse rather than absorb.
            kind = rng.choice(["unknown_device", "missing_device", "empty_payload"])
            payload: dict[str, Any]
            if kind == "unknown_device":
                payload = {"device_id": f"ghost-{index:04d}", "patch_state": "current"}
            elif kind == "missing_device":
                payload = {"patch_state": "current"}
            else:
                payload = {}
            envelopes.append({
                "schema_version": "1", "event_id": f"corpus-bad-{index:04d}", "source": "endpoint-agent",
                "occurred_at": stamp(), "correlation_id": f"corpus-malformed-{index:04d}",
                "idempotency_key": f"corpus-bad-{index:04d}", "payload": payload,
            })

    # Replay a deterministic slice verbatim.  These are byte-identical repeats,
    # which is what an at-least-once delivery pipeline actually produces.
    duplicates = [dict(envelopes[i]) for i in range(0, len(envelopes), 8)]
    return envelopes + duplicates


def _set_posture(service: LabService, device_id: str, posture: str) -> None:
    service.db.execute(
        "UPDATE devices SET posture_status = ?, updated_at = ? WHERE id = ?",
        (posture, utc_now(), device_id))


def exercise_gates(service: LabService, seed: int = DEFAULT_SEED) -> dict[str, int]:
    """Drive the authorization gate over every actionable alert in the corpus.

    Ingest alone never reaches the policy layer, so measuring denial behaviour
    means actually attempting the privileged actions.  Each actionable alert
    gets a containment change and one of six deterministic attempt patterns,
    five of which the policy must refuse.
    """
    rng = random.Random(seed + 1)
    analyst = service.actor("carol.analyst")
    approver = service.actor("diana.approver")
    manager = service.actor("alice.manager")
    employee = service.actor("erin.employee")

    tickets = service.db.query_all(
        """SELECT t.id, t.correlation_id, a.device_id FROM tickets t
        JOIN alert_ticket_links l ON l.ticket_id = t.id
        JOIN alerts a ON a.id = l.alert_id
        WHERE a.benign = 0 ORDER BY t.created_at, t.id"""
    )
    attempts = {"attempted": 0, "allowed": 0, "denied": 0}

    for index, ticket in enumerate(tickets):
        device_id = ticket["device_id"]
        if not device_id:
            continue
        correlation = ticket["correlation_id"]
        pattern = rng.choice([
            "no_approval", "self_approval", "wrong_role", "stale_posture",
            "premature_close", "clean",
        ])
        # The self-approval case raises the change under the approver's own name
        # so the denial isolates separation of duties.  Raising it as the analyst
        # would also trip required_role_missing and prove less.
        requester = approver if pattern == "self_approval" else analyst
        change_id = service.create_change(
            change_type="containment", title=f"Isolate {device_id}", requester=requester,
            target_id=device_id, risk="high", idempotency_key=f"corpus-contain-{index:04d}",
            correlation_id=correlation)

        def attempt(action: Callable[[], Any]) -> None:
            attempts["attempted"] += 1
            try:
                action()
                attempts["allowed"] += 1
            except AuthorizationError:
                attempts["denied"] += 1

        contain = partial(service.execute_containment, change_id, analyst)
        if pattern == "no_approval":
            attempt(contain)
        elif pattern == "self_approval":
            attempt(partial(service.approve_change, change_id, approver, "self approval attempt"))
        elif pattern == "wrong_role":
            attempt(partial(service.approve_change, change_id, employee, "unauthorized approval"))
        elif pattern == "premature_close":
            attempt(partial(service.close_ticket, ticket["id"], manager,
                            closed_reason="closed without evidence", correlation_id=correlation))
        elif pattern == "stale_posture":
            service.approve_change(change_id, approver, "approved for containment")
            _set_posture(service, device_id, "stale")
            attempt(contain)
            _set_posture(service, device_id, "healthy")
        else:
            service.approve_change(change_id, approver, "approved for containment")
            _set_posture(service, device_id, "healthy")
            attempt(contain)

    return attempts


def as_markdown(result: dict[str, Any]) -> str:
    """Render a measurement run as the table used in docs/MEASUREMENTS.md."""
    def pct(value: float) -> str:
        return f"{value * 100:.1f}%"

    rows = [
        ("Events submitted (including replays)", str(result["events_submitted"])),
        ("Unique events accepted", str(result["unique_events_accepted"])),
        ("Duplicate envelopes rejected at ingest",
         f"{result['duplicate_events_rejected']} ({pct(result['duplicate_rejection_rate'])} of submissions)"),
        ("Malformed events routed to dead letter",
         f"{result['events_dead_lettered']} ({pct(result['dead_letter_rate'])} of accepted)"),
        ("Events processed to completion", str(result["events_processed"])),
        ("Alerts created", str(result["alerts"])),
        ("Benign alerts",
         f"{result['benign_alerts']} ({pct(result['benign_alert_rate'])} of alerts)"),
        ("Actionable alerts", str(result["actionable_alerts"])),
        ("Benign alerts that opened a ticket", str(result["benign_alerts_that_opened_a_ticket"])),
        ("Security incident tickets opened", str(result["security_incident_tickets"])),
        ("Alert-to-ticket links", str(result["alert_ticket_links"])),
        ("Device posture snapshots recorded", str(result["device_snapshots"])),
        ("Privileged actions attempted", str(result["privileged_attempts"])),
        ("Privileged actions allowed", str(result["privileged_attempts_allowed"])),
        ("Privileged actions denied", str(result["privileged_attempts_denied"])),
        ("Policy decisions recorded", str(result["policy_decisions"])),
        ("Audit records written", str(result["audit_records"])),
        ("Audit hash chain", result["audit_chain"]),
        ("Wall-clock runtime", f"{result['elapsed_seconds']:.2f}s on {result['engine']}"),
    ]
    table = "\n".join(f"| {label} | {value} |" for label, value in rows)
    reasons = "\n".join(f"| `{reason}` | {count} |"
                        for reason, count in result["denials_by_reason"].items())
    return (f"| Measurement | Result |\n| --- | ---: |\n{table}\n\n"
            f"| Denial reason | Count |\n| --- | ---: |\n{reasons}\n")


def _denials_by_reason(service: LabService) -> dict[str, int]:
    """Count denial reasons across every recorded deny decision."""
    counts: dict[str, int] = {}
    rows = service.db.query_all(
        "SELECT reasons FROM policy_decisions WHERE decision = 'deny'")
    for row in rows:
        for reason in parse_json(row["reasons"]):
            if reason in STRUCTURAL_DENIALS:
                counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items()))


def run(count: int = DEFAULT_COUNT, seed: int = DEFAULT_SEED,
        db: Database | None = None) -> dict[str, Any]:
    """Push a generated corpus through the real ingest path and measure it."""
    service = LabService(db or Database("sqlite:///:memory:"))
    service.seed()
    envelopes = generate(count, seed)

    started = time.perf_counter()
    submitted = accepted = duplicates_rejected = 0
    for envelope in envelopes:
        submitted += 1
        result = service.ingest_event(envelope, process=False)
        if result.get("duplicate"):
            duplicates_rejected += 1
        else:
            accepted += 1

    drained = {"processed": 0, "failed": 0}
    while True:
        batch = service.process_pending_events(limit=200)
        drained["processed"] += batch["processed"]
        drained["failed"] += batch["failed"]
        if batch["remaining"] == 0 or (batch["processed"] == 0 and batch["failed"] == 0):
            break
    gate = exercise_gates(service, seed)
    elapsed = time.perf_counter() - started

    one = service.db.query_one
    alerts = one("SELECT COUNT(*) AS count FROM alerts")["count"]
    benign_alerts = one("SELECT COUNT(*) AS count FROM alerts WHERE benign = 1")["count"]
    actionable_alerts = alerts - benign_alerts
    benign_with_ticket = one(
        """SELECT COUNT(*) AS count FROM alert_ticket_links
        WHERE alert_id IN (SELECT id FROM alerts WHERE benign = 1)"""
    )["count"]
    dead_letter = one("SELECT COUNT(*) AS count FROM events WHERE status = 'dead_letter'")["count"]
    denials = service.db.query_all(
        """SELECT action, COUNT(*) AS count FROM policy_decisions
        WHERE decision = 'deny' GROUP BY action ORDER BY action"""
    )

    return {
        "seed": seed,
        "requested_count": count,
        "events_submitted": submitted,
        "unique_events_accepted": accepted,
        "duplicate_events_rejected": duplicates_rejected,
        "duplicate_rejection_rate": duplicates_rejected / submitted if submitted else 0.0,
        "events_processed": drained["processed"],
        "events_dead_lettered": dead_letter,
        "dead_letter_rate": dead_letter / accepted if accepted else 0.0,
        "alerts": alerts,
        "benign_alerts": benign_alerts,
        "actionable_alerts": actionable_alerts,
        "benign_alert_rate": benign_alerts / alerts if alerts else 0.0,
        "benign_alerts_that_opened_a_ticket": benign_with_ticket,
        "tickets": one("SELECT COUNT(*) AS count FROM tickets")["count"],
        "security_incident_tickets": one(
            "SELECT COUNT(*) AS count FROM tickets WHERE category = 'security-incident'")["count"],
        "alert_ticket_links": one("SELECT COUNT(*) AS count FROM alert_ticket_links")["count"],
        "device_snapshots": one("SELECT COUNT(*) AS count FROM device_snapshots")["count"],
        "privileged_attempts": gate["attempted"],
        "privileged_attempts_allowed": gate["allowed"],
        "privileged_attempts_denied": gate["denied"],
        "policy_decisions": one("SELECT COUNT(*) AS count FROM policy_decisions")["count"],
        "policy_denials": one(
            "SELECT COUNT(*) AS count FROM policy_decisions WHERE decision = 'deny'")["count"],
        "denials_by_action": {row["action"]: row["count"] for row in denials},
        "denials_by_reason": _denials_by_reason(service),
        "audit_records": one("SELECT COUNT(*) AS count FROM audit_events")["count"],
        "audit_chain": service.verify_audit_chain()["status"],
        "elapsed_seconds": round(elapsed, 3),
        "engine": service.db.kind,
    }
