"""Open Policy Agent evaluator for the lab control plane.

The Python evaluator in :mod:`lab.policy` is the default runtime path so that
offline verification stays dependency-free.  This module is the second
implementation of the same contract: it shells out to the ``opa`` binary and
evaluates ``policies/authorization.rego``.

Two things use it.  ``LAB_POLICY_ENGINE=opa`` routes every runtime decision
through Rego, which is how the bundle is exercised as an enforcement path
rather than as documentation.  ``tests/test_policy_parity.py`` uses
:func:`evaluate_batch` to push a matrix of inputs through Rego in one process
invocation and compare the results against Python.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any


POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"
QUERY_SINGLE = "data.meridian.authorization.decision"
QUERY_BATCH = "data.meridian.authorization.batch"


class OpaUnavailable(RuntimeError):
    """Raised when the opa binary is not on PATH."""


def opa_binary() -> str | None:
    """Return the opa executable, honouring the LAB_OPA_BIN override."""
    override = os.environ.get("LAB_OPA_BIN")
    if override:
        return override if Path(override).exists() else None
    return shutil.which("opa")


def available() -> bool:
    return opa_binary() is not None


def _run(query: str, stdin_input: dict[str, Any]) -> Any:
    binary = opa_binary()
    if binary is None:
        raise OpaUnavailable("opa binary not found; set LAB_OPA_BIN or install opa")
    proc = subprocess.run(
        [binary, "eval", "--format", "json", "--stdin-input",
         "--data", str(POLICY_DIR), query],
        input=json.dumps(stdin_input),
        capture_output=True,
        text=True,
        check=False,
    )
    # opa exits 0 with an empty result set when a query is undefined, so an
    # undefined result is caught below rather than by the exit code.
    if proc.returncode != 0:
        raise RuntimeError(f"opa eval failed ({proc.returncode}): {proc.stderr.strip()}")
    payload = json.loads(proc.stdout)
    results = payload.get("result") or []
    if not results:
        raise RuntimeError(f"opa returned an undefined result for {query}")
    return results[0]["expressions"][0]["value"]


def evaluate(decision_input: dict[str, Any]) -> tuple[bool, tuple[str, ...]]:
    """Evaluate one decision input.  Returns (allow, sorted denial reasons)."""
    value = _run(QUERY_SINGLE, decision_input)
    return bool(value["allow"]), tuple(value["deny"])


def evaluate_batch(inputs: list[dict[str, Any]]) -> list[tuple[bool, tuple[str, ...]]]:
    """Evaluate many decision inputs in a single opa invocation."""
    if not inputs:
        return []
    value = _run(QUERY_BATCH, {"cases": inputs})
    return [(bool(entry["allow"]), tuple(entry["deny"])) for entry in value]
