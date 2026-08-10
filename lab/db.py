"""Small database layer that runs on SQLite offline and PostgreSQL in Compose.

The application deliberately uses UUID/text identifiers and portable SQL so the
offline verification suite does not need a running database service.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Iterator
from uuid import uuid4


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    department TEXT NOT NULL,
    roles TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    mfa_enrolled INTEGER NOT NULL DEFAULT 0,
    external_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    asset_tag TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL UNIQUE,
    owner_user_id TEXT,
    status TEXT NOT NULL,
    os_name TEXT NOT NULL,
    os_version TEXT NOT NULL,
    patch_state TEXT NOT NULL,
    last_seen_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_snapshots (
    id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    heartbeat TEXT NOT NULL,
    inventory TEXT NOT NULL,
    patch_state TEXT NOT NULL,
    source_version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(source, event_id),
    UNIQUE(source, idempotency_key)
);
CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    priority TEXT NOT NULL,
    status TEXT NOT NULL,
    requester_user_id TEXT,
    assignee_user_id TEXT,
    source_event_id TEXT,
    due_at TEXT,
    correlation_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_events (
    id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL,
    actor_user_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS slas (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    priority TEXT NOT NULL,
    response_minutes INTEGER NOT NULL,
    resolution_minutes INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kb_entries (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    source_event_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    device_id TEXT,
    user_id TEXT,
    disposition TEXT NOT NULL,
    benign INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_ticket_links (
    alert_id TEXT NOT NULL,
    ticket_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(alert_id, ticket_id)
);
CREATE TABLE IF NOT EXISTS alert_enrichments (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changes (
    id TEXT PRIMARY KEY,
    change_type TEXT NOT NULL,
    title TEXT NOT NULL,
    requester_user_id TEXT NOT NULL,
    target_id TEXT,
    status TEXT NOT NULL,
    risk TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    correlation_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    change_id TEXT NOT NULL,
    approver_user_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(change_id, approver_user_id)
);
CREATE TABLE IF NOT EXISTS containment_actions (
    id TEXT PRIMARY KEY,
    change_id TEXT NOT NULL UNIQUE,
    device_id TEXT NOT NULL,
    status TEXT NOT NULL,
    output TEXT NOT NULL,
    executed_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    cve TEXT NOT NULL,
    package_name TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    fixed_version TEXT NOT NULL,
    severity TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    status TEXT NOT NULL,
    first_seen_scan_id TEXT,
    last_seen_scan_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    scanner TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    database_version TEXT NOT NULL,
    subject TEXT NOT NULL,
    sbom_sha256 TEXT NOT NULL,
    findings_count INTEGER NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    content TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    producer TEXT NOT NULL,
    source_version TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    expires_at TEXT,
    status TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_verifications (
    id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL,
    verifier TEXT NOT NULL,
    result TEXT NOT NULL,
    reason TEXT NOT NULL,
    verified_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    actor_user_id TEXT,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    correlation_id TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS configuration_snapshots (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(name, content_sha256)
);
CREATE TABLE IF NOT EXISTS drift_findings (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    actual_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_correlation ON audit_events(correlation_id);
CREATE INDEX IF NOT EXISTS idx_evidence_subject ON evidence(subject_type, subject_id);
CREATE INDEX IF NOT EXISTS idx_events_correlation ON events(correlation_id);
CREATE INDEX IF NOT EXISTS idx_device_snapshots_device ON device_snapshots(device_id, collected_at);
CREATE TABLE IF NOT EXISTS event_effects (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    effect_type TEXT NOT NULL,
    effect_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(event_id, effect_type, effect_id)
);
CREATE TABLE IF NOT EXISTS outbox_jobs (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TEXT NOT NULL,
    locked_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_decisions (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    decision TEXT NOT NULL,
    actor_user_id TEXT,
    target_type TEXT,
    target_id TEXT,
    policy_version TEXT NOT NULL,
    reasons TEXT NOT NULL,
    input TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_reviews (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    due_at TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_review_items (
    id TEXT PRIMARY KEY,
    review_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    entitlement TEXT NOT NULL,
    decision TEXT NOT NULL,
    reviewer_user_id TEXT,
    reason TEXT,
    decided_at TEXT,
    UNIQUE(review_id, user_id, entitlement)
);
CREATE TABLE IF NOT EXISTS break_glass_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    approved_by TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS build_attestations (
    id TEXT PRIMARY KEY,
    artifact TEXT NOT NULL,
    digest TEXT NOT NULL,
    sbom_sha256 TEXT,
    provenance_sha256 TEXT,
    verifier TEXT NOT NULL,
    status TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(artifact, digest)
);
CREATE INDEX IF NOT EXISTS idx_outbox_status ON outbox_jobs(status, available_at);
CREATE INDEX IF NOT EXISTS idx_policy_correlation ON policy_decisions(correlation_id);
CREATE INDEX IF NOT EXISTS idx_event_effects_event ON event_effects(event_id);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def json_text(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def parse_json(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return value


class Database:
    def __init__(self, url: str | None = None):
        self.url = url or os.getenv("LAB_DATABASE_URL", "sqlite:///.lab/lab.sqlite3")
        self.kind = "postgres" if self.url.startswith(("postgres://", "postgresql://")) else "sqlite"
        self.conn: Any = None

    def connect(self) -> "Database":
        if self.conn is not None:
            return self
        if self.kind == "postgres":
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("PostgreSQL mode requires psycopg[binary]; use the Compose image or install dependencies") from exc
            self.conn = psycopg.connect(self.url, row_factory=dict_row, autocommit=True)
        else:
            path = self.url.removeprefix("sqlite:///")
            if path != ":memory:":
                os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            self.conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys=ON")
        return self

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def _sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.kind == "postgres" else sql

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        self.connect()
        return self.conn.execute(self._sql(sql), params)

    def executemany(self, sql: str, rows: list[tuple[Any, ...]]) -> Any:
        self.connect()
        return self.conn.executemany(self._sql(sql), rows)

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        row = self.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        return [dict(row) for row in self.execute(sql, params).fetchall()]

    @contextlib.contextmanager
    def transaction(self) -> Iterator["Database"]:
        self.connect()
        try:
            yield self
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def init_schema(self) -> None:
        self.connect()
        if self.kind == "sqlite":
            self.conn.executescript(SCHEMA)
        else:
            # Multiple Compose services initialize the same database at startup.
            # PostgreSQL's CREATE TABLE IF NOT EXISTS is not sufficient by itself:
            # concurrent first creators can still race while registering the
            # relation in pg_type.  Serialize the migration bootstrap per DB.
            with self.conn.transaction():
                self.conn.execute("SELECT pg_advisory_xact_lock(48392017)")
                with self.conn.cursor() as cursor:
                    cursor.execute(SCHEMA)
        self.conn.commit()
        self._ensure_evolved_schema()

    def _ensure_evolved_schema(self) -> None:
        """Apply additive changes for databases created by earlier releases."""
        columns = {
            "users": {
                "mfa_method": "TEXT NOT NULL DEFAULT 'totp'",
                "mfa_last_verified_at": "TEXT",
            },
            "devices": {
                "posture_status": "TEXT NOT NULL DEFAULT 'unknown'",
                "snapshot_seq": "INTEGER NOT NULL DEFAULT 0",
                "posture_hash": "TEXT",
            },
            "device_snapshots": {
                "sequence": "INTEGER NOT NULL DEFAULT 0",
                "posture": "TEXT NOT NULL DEFAULT 'unknown'",
                "snapshot_sha256": "TEXT",
                "agent_version": "TEXT NOT NULL DEFAULT 'agent-0.1.0'",
            },
            "events": {
                "actor_user_id": "TEXT",
                "payload_sha256": "TEXT",
                "handler_version": "TEXT",
                "attempts": "INTEGER NOT NULL DEFAULT 0",
                "last_error": "TEXT",
                "next_attempt_at": "TEXT",
                "processed_at": "TEXT",
                "trace_id": "TEXT",
            },
            "tickets": {
                "sla_id": "TEXT",
                "response_due_at": "TEXT",
                "resolution_due_at": "TEXT",
                "closed_reason": "TEXT",
            },
            "changes": {
                "expires_at": "TEXT",
                "policy_version": "TEXT NOT NULL DEFAULT '1'",
            },
            "approvals": {
                "expires_at": "TEXT",
                "revoked_at": "TEXT",
                "policy_version": "TEXT NOT NULL DEFAULT '1'",
            },
            "evidence": {
                "parent_hash": "TEXT",
                "producer_build_id": "TEXT",
                "source_event_id": "TEXT",
                "policy_version": "TEXT NOT NULL DEFAULT '1'",
            },
            "audit_events": {
                "prev_hash": "TEXT",
                "record_hash": "TEXT",
                "policy_version": "TEXT NOT NULL DEFAULT '1'",
            },
        }
        for table, table_columns in columns.items():
            existing = set()
            if self.kind == "sqlite":
                existing = {row[1] for row in self.conn.execute(f"PRAGMA table_info({table})").fetchall()}
            else:
                rows = self.conn.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = %s", (table,)
                ).fetchall()
                existing = {row[0] if not isinstance(row, dict) else row["column_name"] for row in rows}
            for name, definition in table_columns.items():
                if name in existing:
                    continue
                if self.kind == "postgres":
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {definition}")
                else:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
        self._backfill_audit_chain()
        self._backfill_event_outbox()
        self.conn.commit()

    def _backfill_audit_chain(self) -> None:
        rows = self.query_all("SELECT * FROM audit_events ORDER BY created_at, id")
        previous = "GENESIS"
        for row in rows:
            body = json_text({
                "id": row["id"], "actor_user_id": row.get("actor_user_id"), "action": row["action"],
                "outcome": row["outcome"], "target_type": row.get("target_type"), "target_id": row.get("target_id"),
                "correlation_id": row["correlation_id"], "details": parse_json(row["details"]),
                "prev_hash": previous, "policy_version": row.get("policy_version") or "2026-08-10-control-plane-v2",
            })
            record_hash = hashlib.sha256(body.encode()).hexdigest()
            self.conn.execute(
                self._sql("UPDATE audit_events SET prev_hash = ?, record_hash = ?, policy_version = ? WHERE id = ?"),
                (previous, record_hash, row.get("policy_version") or "2026-08-10-control-plane-v2", row["id"]),
            )
            previous = record_hash

    def _backfill_event_outbox(self) -> None:
        rows = self.query_all("SELECT id, created_at FROM events WHERE status IN ('accepted', 'queued')")
        for row in rows:
            self.conn.execute(
                self._sql("UPDATE events SET status = 'queued' WHERE id = ? AND status = 'accepted'"), (row["id"],)
            )
            self.conn.execute(
                self._sql("INSERT INTO outbox_jobs (id, event_id, status, attempts, available_at, created_at, updated_at) VALUES (?, ?, 'ready', 0, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING"),
                (str(uuid4()), row["id"], row["created_at"], row["created_at"], row["created_at"]),
            )
