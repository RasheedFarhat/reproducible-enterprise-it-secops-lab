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
from .sigma import run_qa
from .workflows import LabService


def service(url: str | None = None) -> LabService:
    db = Database(url)
    return LabService(db)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="labctl", description="Reproducible Enterprise IT/SecOps Lab")
    root.add_argument("--database", default=os.getenv("LAB_DATABASE_URL"), help="database URL; defaults to SQLite .lab/lab.sqlite3")
    sub = root.add_subparsers(dest="command", required=True)
    sub.add_parser("seed")
    scenario = sub.add_parser("scenario")
    scenario.add_argument("name", choices=["joiner-mover-leaver", "suspicious-endpoint", "vulnerability"])
    sub.add_parser("verify")
    sub.add_parser("evidence")
    sub.add_parser("sigma-qa")
    drift = sub.add_parser("drift-check")
    drift.add_argument("--paths", nargs="*", default=["compose.yaml", "Makefile", "pyproject.toml", "rules"])
    serve = sub.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "sigma-qa":
        result = run_qa()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if not result["failures"] and result["parity"] == result["compiled"] else 1
    if args.command == "serve":
        from .api import serve
        serve(args.host, args.port, args.database)
        return 0
    lab = service(args.database)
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
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

