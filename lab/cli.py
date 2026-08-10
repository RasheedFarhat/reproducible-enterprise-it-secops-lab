"""Command-line entry point for the lab."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .db import Database
from .drift import check
from .report import write_evidence_pack
from .workflows import LabService


def service(url: str | None = None) -> LabService:
    db = Database(url)
    return LabService(db)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="labctl", description="IT SecOps Lab")
    root.add_argument("--database", default=os.getenv("LAB_DATABASE_URL"), help="database URL; defaults to SQLite .lab/lab.sqlite3")
    sub = root.add_subparsers(dest="command", required=True)
    sub.add_parser("seed")
    scenario = sub.add_parser("scenario")
    scenario.add_argument("name", choices=["joiner-mover-leaver", "suspicious-endpoint", "vulnerability"])
    sub.add_parser("verify")
    sub.add_parser("evidence")
    sub.add_parser("worker")
    sub.add_parser("audit-verify")
    sub.add_parser("metrics")
    case = sub.add_parser("case")
    case.add_argument("correlation_id")
    scanner = sub.add_parser("scanner-ingest")
    scanner.add_argument("path")
    access_review = sub.add_parser("access-review")
    access_review.add_argument("name")
    break_glass = sub.add_parser("break-glass")
    break_glass.add_argument("action", choices=["request", "approve"])
    break_glass.add_argument("value")
    drift = sub.add_parser("drift-check")
    drift.add_argument("--paths", nargs="*", default=["compose.yaml", "Makefile", "pyproject.toml", "policies"])
    corpus = sub.add_parser("corpus", help="run a seeded synthetic corpus and report measured rates")
    corpus.add_argument("--count", type=int, default=600)
    corpus.add_argument("--seed", type=int, default=20260810)
    corpus.add_argument("--markdown", action="store_true", help="emit the docs/MEASUREMENTS.md table")
    serve = sub.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "serve":
        from .api import serve
        serve(args.host, args.port, args.database)
        return 0
    lab = service(args.database)
    if args.command == "worker":
        print(json.dumps(lab.process_pending_events(), indent=2, sort_keys=True))
        return 0
    if args.command == "audit-verify":
        result = lab.verify_audit_chain()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] == "valid" else 1
    if args.command == "metrics":
        print(json.dumps(lab.metrics(), indent=2, sort_keys=True))
        return 0
    if args.command == "case":
        print(json.dumps(lab.trace(args.correlation_id), indent=2, sort_keys=True, default=str))
        return 0
    if args.command == "scanner-ingest":
        payload = json.loads(Path(args.path).read_text())
        lab.seed()
        scan_id = lab.ingest_scan(payload)
        print(json.dumps({"scan_id": scan_id, "metrics": lab.metrics()}, indent=2, sort_keys=True))
        return 0
    if args.command == "access-review":
        lab.seed()
        review_id = lab.create_access_review(args.name, lab.actor("eve.auditor"))
        print(json.dumps({"review_id": review_id}, indent=2))
        return 0
    if args.command == "break-glass":
        lab.seed()
        if args.action == "request":
            session_id = lab.request_break_glass(lab.actor("carol.analyst"), args.value)
            print(json.dumps({"session_id": session_id}, indent=2))
        else:
            lab.approve_break_glass(args.value, lab.actor("diana.approver"))
            print(json.dumps({"session_id": args.value, "status": "active"}, indent=2))
        return 0
    if args.command == "seed":
        print(json.dumps(lab.seed(), indent=2))
        return 0
    if args.command == "scenario":
        lab.seed()
        if args.name == "joiner-mover-leaver":
            result = lab.run_joiner_mover_leaver()
        elif args.name == "suspicious-endpoint":
            result = lab.run_suspicious_endpoint()
        else:
            result = lab.run_vulnerability()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.command == "evidence":
        print(write_evidence_pack(lab.db))
        return 0
    if args.command == "drift-check":
        result = check(lab.db, args.paths)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] in {"clean", "baseline_created"} else 1
    if args.command == "verify":
        from .verify import run_all
        return run_all()
    if args.command == "corpus":
        from .corpus import run as run_corpus, as_markdown
        # A measurement run must not touch operational state, so it always uses
        # its own throwaway database rather than --database.
        result = run_corpus(count=args.count, seed=args.seed)
        print(as_markdown(result) if args.markdown else json.dumps(result, indent=2, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
