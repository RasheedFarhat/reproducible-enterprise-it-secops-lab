"""Evidence hashing and freshness verification."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from .db import Database, json_text, utc_now


def canonical_json(content: Any) -> str:
    return json.dumps(content, sort_keys=True, separators=(",", ":"))


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def capture(
    db: Database,
    *,
    kind: str,
    subject_type: str,
    subject_id: str,
    content: Any,
    producer: str,
    source_version: str,
    correlation_id: str,
    ttl_minutes: int | None = None,
    source_event_id: str | None = None,
    policy_version: str = "2026-08-10-control-plane-v2",
) -> str:
    evidence_id = str(uuid4())
    content_text = canonical_json(content)
    captured_at = utc_now()
    expires_at = None
    if ttl_minutes is not None:
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).replace(microsecond=0).isoformat()
    previous = db.query_one(
        "SELECT content_sha256 FROM evidence WHERE correlation_id = ? ORDER BY created_at DESC, id DESC LIMIT 1",
        (correlation_id,),
    )
    db.execute(
        """INSERT INTO evidence
        (id, kind, subject_type, subject_id, content, content_sha256, producer,
         source_version, captured_at, expires_at, status, correlation_id, created_at,
         parent_hash, producer_build_id, source_event_id, policy_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'review_required', ?, ?, ?, ?, ?, ?)""",
        (evidence_id, kind, subject_type, subject_id, content_text, sha256_text(content_text),
         producer, source_version, captured_at, expires_at, correlation_id, captured_at,
         previous["content_sha256"] if previous else None, os.getenv("LAB_BUILD_ID", "local"),
         source_event_id, policy_version),
    )
    return evidence_id


def verify(db: Database, evidence_id: str, *, verifier: str = "system") -> tuple[bool, str]:
    row = db.query_one("SELECT * FROM evidence WHERE id = ?", (evidence_id,))
    if row is None:
        return False, "evidence does not exist"
    actual_hash = sha256_text(row["content"])
    if actual_hash != row["content_sha256"]:
        result, reason = False, "content hash mismatch"
    elif row["expires_at"] and row["expires_at"] <= utc_now():
        result, reason = False, "evidence is stale"
    elif not row["source_version"] or not row["producer"]:
        result, reason = False, "source version is missing"
    elif row["status"] in {"stale", "rejected", "superseded"}:
        result, reason = False, f"evidence is already {row['status']}"
    else:
        result, reason = True, "hash, freshness, and source version verified"
    status = "verified" if result else ("stale" if "stale" in reason else "rejected")
    db.execute("UPDATE evidence SET status = ? WHERE id = ?", (status, evidence_id))
    db.execute(
        """INSERT INTO evidence_verifications
        (id, evidence_id, verifier, result, reason, verified_at)
        VALUES (?, ?, ?, ?, ?, ?)""",
        (str(uuid4()), evidence_id, verifier, "verified" if result else "failed", reason, utc_now()),
    )
    return result, reason
