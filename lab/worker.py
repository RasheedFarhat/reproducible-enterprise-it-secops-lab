"""Small PostgreSQL/SQLite-compatible event outbox worker."""

from __future__ import annotations

import argparse
import os
import time

from .db import Database
from .workflows import LabService


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab-event-worker")
    parser.add_argument("--database", default=os.getenv("LAB_DATABASE_URL"))
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    args = parser.parse_args(argv)
    service = LabService(Database(args.database))
    while True:
        service.process_pending_events()
        if args.once:
            return 0
        time.sleep(args.poll_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
