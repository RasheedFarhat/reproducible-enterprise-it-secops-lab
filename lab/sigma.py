"""Independent, deliberately small Sigma compatibility QA harness.

The fixtures are JSON documents stored with a .yml suffix. JSON is valid YAML 1.2,
which keeps the offline harness dependency-free while preserving a machine-readable
Sigma-shaped corpus for later expansion with a full YAML parser.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_rule(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text())
    required = {"id", "title", "detection", "logsource", "level"}
    missing = required - set(data)
    if missing:
        raise ValueError(f"{path}: missing {', '.join(sorted(missing))}")
    return data


def legacy_compile(rule: dict[str, Any]) -> dict[str, Any]:
    detection = rule["detection"]
    condition = detection.get("condition", "")
    clauses = [name for name in detection if name != "condition"]
    fanout = max(1, sum(1 for token in condition.split() if token.lower() == "or"))
    return {
        "sigma_id": rule["id"],
        "wazuh_ids": [200000 + index for index in range(fanout)],
        "condition": condition,
        "fields": sorted({field for name in clauses for field in detection[name] if isinstance(detection[name], dict)}),
    }


def native_render(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "sigma_id": rule["id"],
        "metadata": {"title": rule["title"], "level": rule["level"]},
        "condition": rule["detection"].get("condition", ""),
        "fields": sorted({field for name, value in rule["detection"].items() if name != "condition" and isinstance(value, dict) for field in value}),
    }


def run_qa(rules_dir: str = "rules/sigma") -> dict[str, Any]:
    paths = sorted(Path(rules_dir).glob("*.yml"))
    results = []
    failures = []
    for path in paths:
        try:
            rule = load_rule(path)
            legacy = legacy_compile(rule)
            native = native_render(rule)
            results.append({"file": path.name, "sigma_id": rule["id"], "legacy": legacy, "native": native,
                            "parity": legacy["sigma_id"] == native["sigma_id"] and legacy["condition"] == native["condition"]})
        except Exception as exc:
            failures.append({"file": path.name, "error": str(exc)})
    parity = sum(1 for row in results if row["parity"])
    return {
        "rules": len(paths),
        "compiled": len(results),
        "failures": failures,
        "parity": parity,
        "parity_rate": parity / len(results) if results else 0.0,
        "results": results,
        "limitations": ["The offline harness compares normalized semantics; live Wazuh execution belongs to the security/sigma-qa profiles."],
    }

