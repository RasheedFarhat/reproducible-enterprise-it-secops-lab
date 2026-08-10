"""Authorization policy for the lab control plane."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


POLICY_VERSION = "2026-08-10-control-plane-v2"

#: Roles that satisfy each action.  An action absent from this table has no
#: satisfying role, so it is denied.  ``policies/authorization.rego`` declares
#: the same table and ``tests/test_policy_parity.py`` fails the build if the two
#: implementations disagree on any decision.
REQUIRED_ROLES: dict[str, frozenset[str]] = {
    "assign_role": frozenset({"manager", "helpdesk", "lab_admin"}),
    "activate_identity": frozenset({"manager", "helpdesk", "lab_admin"}),
    "triage_alert": frozenset({"soc_analyst", "lab_admin"}),
    "execute_containment": frozenset({"soc_analyst", "lab_admin"}),
    "approve_change": frozenset({"approver", "lab_admin"}),
    "create_access_review": frozenset({"auditor", "lab_admin"}),
    "decide_access_review": frozenset({"auditor", "manager", "lab_admin"}),
    "request_break_glass": frozenset({"soc_analyst", "helpdesk", "lab_admin"}),
    "close_case": frozenset({"manager", "helpdesk", "soc_analyst", "auditor", "lab_admin"}),
}

INELIGIBLE_POSTURE = frozenset({"stale", "unknown", "noncompliant"})

PRIVILEGED_ROLES = frozenset({"approver", "lab_admin"})

#: Reasons whose presence means deny.  Every other reason is informational and
#: is retained so the ``policy_decisions`` table records why an allow held.
STRUCTURAL_DENIALS = frozenset({
    "required_role_missing",
    "mfa_required",
    "privileged_role_requires_lab_admin",
    "separation_of_duties_violation",
    "valid_approval_missing",
    "approval_expired",
    "device_posture_not_eligible",
    "fresh_verified_evidence_required",
})


class AuthorizationError(PermissionError):
    pass


@dataclass(frozen=True)
class Actor:
    id: str
    username: str
    roles: frozenset[str]
    mfa_enrolled: bool = False


@dataclass(frozen=True)
class PolicyDecision:
    action: str
    allow: bool
    reasons: tuple[str, ...]
    policy_version: str = POLICY_VERSION

    @property
    def decision(self) -> str:
        return "allow" if self.allow else "deny"

    @property
    def denials(self) -> tuple[str, ...]:
        """The denial reasons only, sorted.  This is the parity surface."""
        return tuple(sorted(r for r in self.reasons if r in STRUCTURAL_DENIALS))


def decision_input(actor: Actor | None, action: str, *, target: dict[str, Any] | None = None,
                   context: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "actor": {
            "id": actor.id if actor else None,
            "username": actor.username if actor else "system",
            "roles": sorted(actor.roles) if actor else ["service"],
            "mfa": bool(actor.mfa_enrolled) if actor else True,
        },
        "request": {"action": action},
        "target": target or {},
        "context": context or {},
    }


def active_engine() -> str:
    """Which evaluator serves runtime decisions: "python" (default) or "opa"."""
    engine = os.environ.get("LAB_POLICY_ENGINE", "python").strip().lower()
    return engine if engine in {"python", "opa"} else "python"


def decide(action: str, actor: Actor | None, *, target: dict[str, Any] | None = None,
           context: dict[str, Any] | None = None) -> PolicyDecision:
    """Evaluate one authorization request through the active policy engine."""
    if active_engine() == "opa":
        from . import opa  # imported lazily so the default path stays dependency-free

        allow, denials = opa.evaluate(
            decision_input(actor, action, target=target, context=context)
        )
        return PolicyDecision(action, allow, denials)
    return decide_python(action, actor, target=target, context=context)


def decide_python(action: str, actor: Actor | None, *, target: dict[str, Any] | None = None,
                  context: dict[str, Any] | None = None) -> PolicyDecision:
    """Evaluate the lab's portable policy contract.

    This is the default runtime path, so offline verification needs no external
    binary.  ``policies/authorization.rego`` implements the same contract over
    the same input shape; ``tests/test_policy_parity.py`` evaluates a matrix of
    inputs through both and fails on any disagreement.  Setting
    ``LAB_POLICY_ENGINE=opa`` routes decisions to the Rego bundle instead.
    """
    actor_roles = actor.roles if actor else frozenset({"service"})
    mfa = actor.mfa_enrolled if actor else True
    actor_id = actor.id if actor else None
    target = target or {}
    context = context or {}
    reasons: list[str] = []

    required = REQUIRED_ROLES.get(action, frozenset())
    if actor_roles & required:
        reasons.append("required_role_present")
    else:
        reasons.append("required_role_missing")

    if action in REQUIRED_ROLES:
        reasons.append("mfa_present" if mfa is True else "mfa_required")

    if action == "assign_role":
        requested = set(target.get("roles") or [])
        if requested & PRIVILEGED_ROLES and "lab_admin" not in actor_roles:
            reasons.append("privileged_role_requires_lab_admin")

    if action == "approve_change":
        requester_id = target.get("requester_user_id")
        if requester_id:
            if requester_id == actor_id:
                reasons.append("separation_of_duties_violation")
            else:
                reasons.append("independent_actor")

    if action == "execute_containment":
        approver_id = target.get("approver_user_id")
        if approver_id:
            if approver_id == actor_id:
                reasons.append("separation_of_duties_violation")
            else:
                reasons.append("independent_approver")
        expires = target.get("approval_expires_at")
        if target.get("approval_status") != "approved":
            reasons.append("valid_approval_missing")
        elif isinstance(expires, str) and expires and expires <= str(context.get("now", "")):
            reasons.append("approval_expired")
        else:
            reasons.append("valid_approval_present")
        if target.get("device_posture") in INELIGIBLE_POSTURE:
            reasons.append("device_posture_not_eligible")

    if action == "close_case":
        if target.get("evidence_status") == "verified":
            reasons.append("fresh_verified_evidence_present")
        else:
            reasons.append("fresh_verified_evidence_required")

    allow = not STRUCTURAL_DENIALS.intersection(reasons)
    return PolicyDecision(action, allow, tuple(reasons))


def require(actor: Actor, role: str, *, mfa: bool = False) -> None:
    if role not in actor.roles and "lab_admin" not in actor.roles:
        raise AuthorizationError(f"actor {actor.username} lacks role {role}")
    if mfa and not actor.mfa_enrolled:
        raise AuthorizationError(f"actor {actor.username} requires MFA for this operation")


def require_any(actor: Actor, roles: set[str], *, mfa: bool = False) -> None:
    if not (actor.roles & roles) and "lab_admin" not in actor.roles:
        wanted = ", ".join(sorted(roles))
        raise AuthorizationError(f"actor {actor.username} lacks one of: {wanted}")
    if mfa and not actor.mfa_enrolled:
        raise AuthorizationError(f"actor {actor.username} requires MFA for this operation")
