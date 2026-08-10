"""Bridge Wazuh JSON alert lines into the canonical event ledger."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from .db import Database, utc_now
from .workflows import LabService


def ingest_line(service: LabService, line: str) -> dict:
    alert = json.loads(line)
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    event_id = str(alert.get("id") or f"{alert.get('timestamp')}:{rule.get('id')}:{agent.get('id')}")
    envelope = {
        "schema_version": "1",
        "event_id": event_id,
        "source": "wazuh",
        "occurred_at": alert.get("timestamp", utc_now()),
        "correlation_id": f"wazuh-{event_id}",
        "idempotency_key": f"wazuh-{event_id}",
        "payload": alert,
    }
    return service.ingest_event(envelope)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wazuh-alert-bridge")
    parser.add_argument("--input", default=os.getenv("WAZUH_ALERT_FILE", "/var/ossec/logs/alerts/alerts.json"))
    parser.add_argument("--database", default=os.getenv("LAB_DATABASE_URL"))
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    args = parser.parse_args(argv)
    service = LabService(Database(args.database))
    service.seed()
    offset = 0
    path = Path(args.input)
    while True:
        if path.exists():
            with path.open() as stream:
                stream.seek(offset)
                for line in stream:
                    if line.strip():
                        ingest_line(service, line)
                offset = stream.tell()
        if args.once:
            return 0
        time.sleep(args.poll_seconds)


if __name__ == "__main__":
    raise SystemExit(main())

