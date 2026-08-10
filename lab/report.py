"""Evidence-pack and human-readable report generation."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import Database, parse_json


def _clean(row: dict[str, Any]) -> dict[str, Any]:
    return {key: parse_json(value) if key in {"roles", "payload", "details", "content", "output", "data"} else value
            for key, value in row.items()}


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
    }
    for filename, rows in datasets.items():
        (root / filename).write_text(json.dumps([_clean(row) for row in rows], indent=2, sort_keys=True) + "\n")

    manifest = []
    for path in sorted(root.glob("*.json")):
        import hashlib
        manifest.append({"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    (root / "manifest.json").write_text(json.dumps({"generated_at": stamp, "files": manifest}, indent=2) + "\n")

    ticket_count = len(datasets["tickets.json"])
    denied_count = sum(1 for row in datasets["audit.json"] if row["outcome"] == "denied")
    verified_count = sum(1 for row in datasets["evidence.json"] if row["status"] == "verified")
    benign_count = sum(1 for row in datasets["alerts.json"] if row["benign"])
    alert_count = len(datasets["alerts.json"])
    report = f"""# Lab evidence report

Generated: `{stamp}`

## Summary

- Tickets: **{ticket_count}**
- Audit denials recorded: **{denied_count}**
- Verified evidence records: **{verified_count}**
- Alerts measured: **{alert_count}**; benign baseline alerts: **{benign_count}**
- Correlation IDs: **{len({row['correlation_id'] for row in datasets['audit.json']})}**

## Traceability

Every event, ticket, change, approval, action, and evidence record is linked by a
correlation ID. The JSON files beside this report are the machine-readable evidence
pack; `manifest.json` contains checksums for the pack files.

## Limitations

This is synthetic lab evidence. It demonstrates control behavior and audit-style
traceability; it is not production telemetry, a compliance attestation, or an
independent measurement of detection accuracy.
"""
    (root / "report.md").write_text(report)
    return str(root)
