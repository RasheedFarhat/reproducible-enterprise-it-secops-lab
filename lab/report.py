"""Evidence-pack and human-readable report generation."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import Database, parse_json


def _clean(row: dict[str, Any]) -> dict[str, Any]:
    json_fields = {"roles", "payload", "details", "content", "output", "data", "reasons", "input"}
    return {key: parse_json(value) if key in json_fields else value for key, value in row.items()}


def lab_audit_chain(db: Database) -> bool:
    rows = db.query_all("SELECT prev_hash, record_hash FROM audit_events ORDER BY created_at, id")
    previous = "GENESIS"
    for row in rows:
        if row.get("prev_hash") != previous:
            return False
        previous = row.get("record_hash") or ""
    return True


def write_evidence_pack(db: Database, output_root: str = "artifacts/evidence") -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = Path(output_root) / stamp
    root.mkdir(parents=True, exist_ok=True)
    datasets = {
        "events.json": db.query_all("SELECT * FROM events ORDER BY created_at"),
        "tickets.json": db.query_all("SELECT * FROM tickets ORDER BY created_at"),
        "changes.json": db.query_all("SELECT * FROM changes ORDER BY created_at"),
        "approvals.json": db.query_all("SELECT * FROM approvals ORDER BY created_at"),
        "audit.json": db.query_all("SELECT * FROM audit_events ORDER BY created_at"),
        "evidence.json": db.query_all("SELECT * FROM evidence ORDER BY created_at"),
        "alerts.json": db.query_all("SELECT * FROM alerts ORDER BY created_at"),
        "vulnerabilities.json": db.query_all("SELECT * FROM vulnerabilities ORDER BY created_at"),
        "policy-decisions.json": db.query_all("SELECT * FROM policy_decisions ORDER BY created_at"),
        "access-reviews.json": db.query_all("SELECT * FROM access_reviews ORDER BY created_at"),
    }
    for filename, rows in datasets.items():
        (root / filename).write_text(json.dumps([_clean(row) for row in rows], indent=2, sort_keys=True) + "\n")

    (root / "events.jsonl").write_text("".join(json.dumps(_clean(row), sort_keys=True) + "\n" for row in datasets["events.json"]))
    evidence_dir = root / "evidence"
    evidence_dir.mkdir()
    for row in datasets["evidence.json"]:
        (evidence_dir / f"{row['id']}.json").write_text(json.dumps(_clean(row), indent=2, sort_keys=True) + "\n")

    timeline = []
    for filename in ("events.json", "audit.json", "evidence.json"):
        for row in datasets[filename]:
            timeline.append({"kind": filename.removesuffix(".json"), "at": row.get("created_at"), "record": _clean(row)})
    timeline.sort(key=lambda row: (row["at"] or "", row["kind"]))
    (root / "timeline.json").write_text(json.dumps(timeline, indent=2, sort_keys=True) + "\n")

    pack_files = sorted(path for path in root.rglob("*") if path.is_file() and path.name not in {"manifest.json", "checksums.txt"})
    manifest = [{"file": str(path.relative_to(root)), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for path in pack_files]
    manifest_payload = {"generated_at": stamp, "policy_version": "2026-08-10-control-plane-v2", "files": manifest}
    (root / "manifest.json").write_text(json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n")
    (root / "checksums.txt").write_text("".join(f"{row['sha256']}  {row['file']}\n" for row in manifest))

    ticket_count = len(datasets["tickets.json"])
    denied_count = sum(1 for row in datasets["audit.json"] if row["outcome"] == "denied")
    verified_count = sum(1 for row in datasets["evidence.json"] if row["status"] == "verified")
    benign_count = sum(1 for row in datasets["alerts.json"] if row["benign"])
    alert_count = len(datasets["alerts.json"])
    metrics = {
        "event_count": len(datasets["events.json"]),
        "ticket_count": ticket_count,
        "alert_count": alert_count,
        "benign_alert_count": benign_count,
        "benign_alert_rate": benign_count / alert_count if alert_count else 0.0,
        "verified_evidence_count": verified_count,
        "policy_denial_count": denied_count,
        "audit_chain": "valid" if lab_audit_chain(db) else "invalid",
    }
    (root / "metrics.json").write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n")
    report = f"""# Lab evidence report

Generated: `{stamp}`

## Summary

- Tickets: **{ticket_count}**
- Audit denials recorded: **{denied_count}**
- Verified evidence records: **{verified_count}**
- Alerts measured: **{alert_count}**; benign baseline alerts: **{benign_count}**
- Correlation IDs: **{len({row['correlation_id'] for row in datasets['audit.json']})}**
- Audit chain: **{metrics['audit_chain']}**
- Evidence pack files: **{len(manifest)}** plus checksums

## Traceability

Every event, ticket, change, approval, action, and evidence record is linked by a
correlation ID. JSON and JSONL files beside this report are the machine-readable
evidence pack; `manifest.json` and `checksums.txt` make file integrity independently
checkable.

## Limitations

This is synthetic lab evidence. It demonstrates control behavior and audit-style
traceability; it is not production telemetry, a compliance attestation, or an
independent measurement of detection accuracy.
"""
    (root / "report.md").write_text(report)
    return str(root)
