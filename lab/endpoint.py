"""Lightweight deterministic endpoint inventory and patch-state agent."""

from __future__ import annotations

import argparse
import os
from uuid import uuid4

from .db import Database, json_text, utc_now


def collect(db: Database, device_id: str, *, patch_state: str = "current") -> str:
    device = db.query_one("SELECT * FROM devices WHERE id = ?", (device_id,))
    if device is None:
        raise KeyError(device_id)
    snapshot_id = str(uuid4())
    inventory = {
        "hostname": device["hostname"],
        "os_name": device["os_name"],
        "os_version": device["os_version"],
        "packages": [{"name": "openssl", "version": "3.0.0"}, {"name": "python", "version": "3.12"}],
        "agent": "meridian-lightweight-agent",
    }
    now = utc_now()
    db.execute(
        """INSERT INTO device_snapshots
        (id, device_id, collected_at, heartbeat, inventory, patch_state, source_version)
        VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (snapshot_id, device_id, now, "healthy", json_text(inventory), patch_state, "agent-0.1.0"),
    )
    db.execute("UPDATE devices SET patch_state = ?, last_seen_at = ?, updated_at = ? WHERE id = ?", (patch_state, now, now, device_id))
    return snapshot_id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab-endpoint-agent")
    parser.add_argument("--database", default=os.getenv("LAB_DATABASE_URL"))
    parser.add_argument("--device", default=None)
    args = parser.parse_args(argv)
    db = Database(args.database)
    db.init_schema()
    devices = db.query_all("SELECT id FROM devices WHERE status != 'quarantined'") if args.device is None else [{"id": args.device}]
    for device in devices:
        print(collect(db, device["id"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

