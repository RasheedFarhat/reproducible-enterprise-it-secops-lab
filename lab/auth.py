"""Local deterministic auth and optional Keycloak JWT verification."""

from __future__ import annotations

import os
from typing import Mapping

from .policy import Actor, AuthorizationError


def actor_from_headers(service, headers: Mapping[str, str]) -> Actor:
    mode = os.getenv("LAB_AUTH_MODE", "deterministic")
    if mode == "deterministic":
        return service.actor(headers.get("X-Lab-Actor", "carol.analyst"))
    authorization = headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        raise AuthorizationError("Keycloak bearer token required")
    try:
        import jwt
        from jwt import PyJWKClient
        key_url = f"{os.getenv('KEYCLOAK_URL', 'http://keycloak:8080')}/realms/{os.getenv('KEYCLOAK_REALM', 'meridian')}/protocol/openid-connect/certs"
        token = authorization.removeprefix("Bearer ")
        signing_key = PyJWKClient(key_url).get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, signing_key, algorithms=["RS256"], options={"verify_aud": False})
    except Exception as exc:
        raise AuthorizationError(f"invalid Keycloak token: {exc}") from exc
    username = claims.get("preferred_username")
    if not username:
        raise AuthorizationError("token has no preferred_username")
    try:
        actor = service.actor(username)
    except KeyError as exc:
        raise AuthorizationError("token subject is not seeded in the lab") from exc
    token_roles = frozenset(claims.get("realm_access", {}).get("roles", []))
    mfa = bool(claims.get("mfa") or any(method in {"otp", "mfa"} for method in claims.get("amr", [])))
    return Actor(actor.id, username, token_roles or actor.roles, mfa or actor.mfa_enrolled)

