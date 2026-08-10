"""Configuration snapshot and drift checks."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterable

from .db import Database, utc_now


def digest_paths(paths: Iterable[str]) -> str:
    digest = hashlib.sha256()
    for raw in sorted(paths):
        path = Path(raw)
        candidates = [path] if path.is_file() else sorted(path.rglob("*")) if path.is_dir() else []
        for candidate in candidates:
            if candidate.is_file():
                digest.update(str(candidate).encode())
                digest.update(candidate.read_bytes())
    return digest.hexdigest()


def check(db: Database, paths: Iterable[str], *, name: str = "repository") -> dict[str, object]:
    actual = digest_paths(paths)
    previous = db.query_one("SELECT * FROM configuration_snapshots WHERE name = ? ORDER BY created_at DESC", (name,))
    if previous is None:
        db.execute("INSERT INTO configuration_snapshots (id, name, content_sha256, content, created_at) VALUES (?, ?, ?, ?, ?)",
                   (hashlib.sha256((name + actual).encode()).hexdigest(), name, actual, "snapshot", utc_now()))
        return {"status": "baseline_created", "name": name, "sha256": actual}
    status = "clean" if previous["content_sha256"] == actual else "drift"
    if status == "drift":
        db.execute("INSERT INTO drift_findings (id, name, expected_sha256, actual_sha256, status, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (hashlib.sha256((name + actual + utc_now()).encode()).hexdigest(), name, previous["content_sha256"], actual, status, "repository configuration changed", utc_now()))
    return {"status": status, "name": name, "expected": previous["content_sha256"], "actual": actual}
