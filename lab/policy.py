"""Authorization policy for the lab control plane."""

from __future__ import annotations

from dataclasses import dataclass


class AuthorizationError(PermissionError):
    pass


@dataclass(frozen=True)
class Actor:
    id: str
    username: str
    roles: frozenset[str]
    mfa_enrolled: bool = False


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

