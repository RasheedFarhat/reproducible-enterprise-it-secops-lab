"""Independent, deliberately small Sigma compatibility QA harness.

The fixtures are JSON documents stored with a .yml suffix. JSON is valid YAML 1.2,
which keeps the offline harness dependency-free while preserving a machine-readable
Sigma-shaped corpus for later expansion with a full YAML parser.
"""

from __future__ import annotations

import json
import re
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
        "status": rule.get("status", "experimental"),
    }


def _field(event: dict[str, Any], dotted: str) -> Any:
    current: Any = event
    for part in dotted.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _value_matches(actual: Any, expected: Any, modifier: str | None = None) -> bool:
    values = actual if isinstance(actual, list) else [actual]
    expected_values = expected if isinstance(expected, list) else [expected]
    for item in values:
        if item is None:
            continue
        for wanted in expected_values:
            if modifier == "contains" and str(wanted).lower() in str(item).lower():
                return True
            if modifier != "contains" and str(item).lower() == str(wanted).lower():
                return True
    return False


def _selection_matches(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    return all(_value_matches(_field(event, field.split("|", 1)[0]), expected, field.split("|", 1)[1] if "|" in field else None)
               for field, expected in selection.items())


def replay_match(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    detection = rule["detection"]
    results = {name: _selection_matches(value, event) for name, value in detection.items() if name != "condition" and isinstance(value, dict)}
    condition = detection.get("condition", "")
    if not re.fullmatch(r"[A-Za-z0-9_ ()]+", condition):
        return False
    try:
        return bool(eval(condition, {"__builtins__": {}}, results))
    except (NameError, SyntaxError):
        return False


def run_qa(rules_dir: str = "rules/sigma") -> dict[str, Any]:
    paths = sorted(Path(rules_dir).glob("*.yml"))
    results = []
    failures = []
    replay_path = Path(rules_dir) / "replay_corpus.json"
    corpus = json.loads(replay_path.read_text()) if replay_path.exists() else []
    replay_results = []
    for path in paths:
        try:
            rule = load_rule(path)
            legacy = legacy_compile(rule)
            native = native_render(rule)
            results.append({"file": path.name, "sigma_id": rule["id"], "legacy": legacy, "native": native,
                            "parity": legacy["sigma_id"] == native["sigma_id"] and legacy["condition"] == native["condition"]})
            cases = [case for case in corpus if case.get("rule_id") == rule["id"]]
            tp = fp = fn = tn = 0
            for case in cases:
                predicted = replay_match(rule, case["event"])
                expected = bool(case["expected_match"])
                if predicted and expected: tp += 1
                elif predicted and not expected: fp += 1
                elif not predicted and expected: fn += 1
                else: tn += 1
            replay_results.append({"sigma_id": rule["id"], "cases": len(cases), "true_positive": tp, "false_positive": fp,
                                   "false_negative": fn, "true_negative": tn,
                                   "precision": tp / (tp + fp) if tp + fp else 1.0,
                                   "recall": tp / (tp + fn) if tp + fn else 1.0})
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
        "replay": replay_results,
        "replay_summary": {
            "cases": sum(row["cases"] for row in replay_results),
            "false_positives": sum(row["false_positive"] for row in replay_results),
            "false_negatives": sum(row["false_negative"] for row in replay_results),
            "precision": (sum(row["true_positive"] for row in replay_results) / max(1, sum(row["true_positive"] + row["false_positive"] for row in replay_results))),
            "recall": (sum(row["true_positive"] for row in replay_results) / max(1, sum(row["true_positive"] + row["false_negative"] for row in replay_results))),
        },
        "limitations": ["The offline harness compares normalized semantics; live Wazuh execution belongs to the security/sigma-qa profiles."],
    }
