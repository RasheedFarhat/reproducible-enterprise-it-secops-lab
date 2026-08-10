"""Minimal Keycloak Admin API adapter used by the lifecycle workflow."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request


class DeterministicIdentityProvider:
    def ensure_user(self, username: str, email: str, display_name: str) -> str:
        return f"kc-sim-{username}"

    def disable_user(self, external_id: str) -> None:
        return

    def assign_realm_roles(self, external_id: str, roles: list[str]) -> None:
        return

    def add_group(self, external_id: str, group_name: str) -> None:
        return

    def require_totp(self, external_id: str) -> None:
        return


class KeycloakIdentityProvider:
    def __init__(self):
        self.base = os.getenv("KEYCLOAK_URL", "http://keycloak:8080").rstrip("/")
        self.realm = os.getenv("KEYCLOAK_REALM", "meridian")
        self.admin = os.getenv("KEYCLOAK_ADMIN", "admin")
        self.password = os.getenv("KEYCLOAK_ADMIN_PASSWORD", "admin")

    def _request(self, method: str, path: str, payload: object | None = None, token: str | None = None):
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                content = response.read()
                return response.status, json.loads(content) if content else None
        except urllib.error.HTTPError as exc:
            content = exc.read().decode(errors="replace")
            return exc.code, json.loads(content) if content else None

    def _token(self) -> str:
        url = f"{self.base}/realms/master/protocol/openid-connect/token"
        data = urllib.parse.urlencode({
            "grant_type": "password", "client_id": "admin-cli",
            "username": self.admin, "password": self.password,
        }).encode()
        request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read())["access_token"]

    def ensure_user(self, username: str, email: str, display_name: str) -> str:
        token = self._token()
        status, _ = self._request("POST", f"/admin/realms/{self.realm}/users", {
            "username": username, "email": email, "enabled": True,
            "firstName": display_name.split(" ", 1)[0], "lastName": display_name.split(" ", 1)[-1],
        }, token)
        status, users = self._request("GET", f"/admin/realms/{self.realm}/users?username={urllib.parse.quote(username)}", token=token)
        if status != 200 or not users:
            raise RuntimeError(f"Keycloak user provisioning failed: status={status}")
        return users[0]["id"]

    def disable_user(self, external_id: str) -> None:
        token = self._token()
        status, _ = self._request("PUT", f"/admin/realms/{self.realm}/users/{external_id}", {"enabled": False}, token)
        if status not in {200, 204}:
            raise RuntimeError(f"Keycloak user disable failed: status={status}")
        self._request("POST", f"/admin/realms/{self.realm}/users/{external_id}/logout", token=token)

    def assign_realm_roles(self, external_id: str, roles: list[str]) -> None:
        token = self._token()
        mappings = []
        for role in sorted(set(roles)):
            status, mapping = self._request(
                "GET", f"/admin/realms/{self.realm}/roles/{urllib.parse.quote(role, safe='')}", token=token
            )
            if status != 200 or not mapping:
                raise RuntimeError(f"Keycloak role lookup failed for {role}: status={status}")
            mappings.append(mapping)
        if mappings:
            status, _ = self._request(
                "POST", f"/admin/realms/{self.realm}/users/{external_id}/role-mappings/realm", mappings, token
            )
            if status not in {200, 204}:
                raise RuntimeError(f"Keycloak role assignment failed: status={status}")

    def add_group(self, external_id: str, group_name: str) -> None:
        token = self._token()
        status, groups = self._request(
            "GET", f"/admin/realms/{self.realm}/groups?search={urllib.parse.quote(group_name)}", token=token
        )
        group = next((item for item in (groups or []) if item.get("name") == group_name), None)
        if status != 200:
            raise RuntimeError(f"Keycloak group lookup failed for {group_name}: status={status}")
        if group is None:
            status, _ = self._request("POST", f"/admin/realms/{self.realm}/groups", {"name": group_name}, token)
            if status not in {201, 204}:
                raise RuntimeError(f"Keycloak group creation failed for {group_name}: status={status}")
            status, groups = self._request(
                "GET", f"/admin/realms/{self.realm}/groups?search={urllib.parse.quote(group_name)}", token=token
            )
            group = next((item for item in (groups or []) if item.get("name") == group_name), None)
        if group is None:
            raise RuntimeError(f"Keycloak group was not available after creation: {group_name}")
        status, _ = self._request(
            "PUT", f"/admin/realms/{self.realm}/users/{external_id}/groups/{group['id']}", token=token
        )
        if status not in {200, 204}:
            raise RuntimeError(f"Keycloak group assignment failed: status={status}")

    def require_totp(self, external_id: str) -> None:
        token = self._token()
        status, user = self._request("GET", f"/admin/realms/{self.realm}/users/{external_id}", token=token)
        if status != 200 or not user:
            raise RuntimeError(f"Keycloak user lookup failed for MFA requirement: status={status}")
        required = sorted(set(user.get("requiredActions", [])) | {"CONFIGURE_TOTP"})
        status, _ = self._request(
            "PUT", f"/admin/realms/{self.realm}/users/{external_id}", {"requiredActions": required}, token
        )
        if status not in {200, 204}:
            raise RuntimeError(f"Keycloak TOTP requirement failed: status={status}")
