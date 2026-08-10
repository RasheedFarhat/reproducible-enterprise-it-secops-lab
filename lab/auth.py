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
        issuer = os.getenv("KEYCLOAK_ISSUER") or f"{os.getenv('KEYCLOAK_URL', 'http://keycloak:8080').rstrip('/')}/realms/{os.getenv('KEYCLOAK_REALM', 'meridian')}"
        audience = os.getenv("KEYCLOAK_AUDIENCE", "lab-control-plane")
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            issuer=issuer,
            options={"require": ["exp", "iat", "sub", "iss"], "verify_aud": False},
        )
        token_aud = claims.get("aud", [])
        if isinstance(token_aud, str):
            token_aud = [token_aud]
        if audience not in token_aud and claims.get("azp") != audience:
            raise AuthorizationError("token audience does not match the control-plane client")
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
    amr = claims.get("amr", [])
    if isinstance(amr, str):
        amr = [amr]
    mfa = bool(claims.get("mfa") or any(method in {"otp", "mfa", "webauthn"} for method in amr))
    # In live mode, database enrollment is not proof that this token completed MFA;
    # the token must carry an MFA-capable authentication method itself.
    return Actor(actor.id, username, token_roles or actor.roles, mfa)
