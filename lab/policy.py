"""Authorization policy for the lab control plane."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


POLICY_VERSION = "2026-08-10-control-plane-v2"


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


def decide(action: str, actor: Actor | None, *, target: dict[str, Any] | None = None,
           context: dict[str, Any] | None = None) -> PolicyDecision:
    """Evaluate the lab's portable policy contract.

    The same input shape is accepted by ``policies/authorization.rego``.  The
    Python evaluator keeps offline verification dependency-free while the Rego
    bundle is available for policy review and optional OPA execution in CI.
    """
    actor_roles = actor.roles if actor else frozenset({"service"})
    mfa = actor.mfa_enrolled if actor else True
    target = target or {}
    context = context or {}
    reasons: list[str] = []

    required_roles = {
        "assign_role": {"manager", "helpdesk", "lab_admin"},
        "activate_identity": {"manager", "helpdesk", "lab_admin"},
        "triage_alert": {"soc_analyst", "lab_admin"},
        "execute_containment": {"soc_analyst", "lab_admin"},
        "approve_change": {"approver", "lab_admin"},
        "create_access_review": {"auditor", "lab_admin"},
        "decide_access_review": {"auditor", "manager", "lab_admin"},
        "request_break_glass": {"soc_analyst", "helpdesk", "lab_admin"},
    }
    allowed_roles = required_roles.get(action, set())
    if not (actor_roles & allowed_roles):
        reasons.append("required_role_missing")
    else:
        reasons.append("required_role_present")
    if action in {"assign_role", "activate_identity", "triage_alert", "execute_containment",
                  "approve_change", "create_access_review", "decide_access_review", "request_break_glass"}:
        if mfa:
            reasons.append("mfa_present")
        else:
            reasons.append("mfa_required")
    if action == "assign_role" and set(target.get("roles", [])) & {"approver", "lab_admin"} and "lab_admin" not in actor_roles:
        reasons.append("privileged_role_requires_lab_admin")
    if action == "approve_change":
        requester_id = target.get("requester_user_id")
        if requester_id and actor and requester_id == actor.id:
            reasons.append("separation_of_duties_violation")
        elif requester_id:
            reasons.append("independent_actor")
    if action == "execute_containment":
        approver_id = target.get("approver_user_id")
        if approver_id and actor and approver_id == actor.id:
            reasons.append("separation_of_duties_violation")
        elif approver_id:
            reasons.append("independent_approver")
    if action == "execute_containment":
        if target.get("approval_status") != "approved":
            reasons.append("valid_approval_missing")
        elif target.get("approval_expires_at") and target["approval_expires_at"] <= context.get("now", ""):
            reasons.append("approval_expired")
        else:
            reasons.append("valid_approval_present")
        if target.get("device_posture") in {"stale", "unknown", "noncompliant"}:
            reasons.append("device_posture_not_eligible")
    if action == "close_case":
        if target.get("evidence_status") != "verified":
            reasons.append("fresh_verified_evidence_required")
        else:
            reasons.append("fresh_verified_evidence_present")
    structural_denials = {
        "required_role_missing", "mfa_required", "privileged_role_requires_lab_admin",
        "separation_of_duties_violation", "valid_approval_missing", "approval_expired",
        "device_posture_not_eligible", "fresh_verified_evidence_required",
    }
    return PolicyDecision(action, not structural_denials.intersection(reasons), tuple(reasons))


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
