# Architecture and runtime profiles

## Design principle

The control plane owns normalized workflow state. Keycloak, Wazuh, endpoint telemetry,
and scanners are source-system adapters. This mirrors an enterprise operating model:
the source system reports an event, while the workflow layer records ownership,
approvals, actions, and evidence.

## Profiles

| Profile | Services | Purpose |
| --- | --- | --- |
| `core` | PostgreSQL, Keycloak, control plane, event worker | Identity and IT operations workflows |
| `security` | PostgreSQL, control plane, Wazuh services, alert bridge | Live security alert path |
| `scanner` | PostgreSQL, control plane, Grype | Vulnerability workflow |
| `sigma-qa` | PostgreSQL, control plane, Wazuh services | Migration/parity experiments |

Only one profile should be active on a constrained laptop. The offline suite does not
need any profile running.

## Control plane boundaries

- `policy.py` is the authorization boundary.
- `workflows.py` is the state-transition and invariant boundary.
- `db.py` is the persistence boundary.
- `evidence.py` is the freshness and integrity boundary.
- `api.py` is the local HTTP boundary.
- `sigma.py` is the compatibility measurement boundary.
- `worker.py` is the retryable outbox processing boundary.
- `report.py` is the evidence-pack and release-artifact boundary.

The API is intentionally small. The CLI is the canonical deterministic demonstration
surface; the API makes the same operations inspectable over HTTP.

The offline CLI uses deterministic actors so tests remain reproducible. The default
Compose API uses Keycloak OIDC bearer validation; set `LAB_AUTH_MODE=deterministic` only
for a deliberately local demonstration. The lifecycle adapter provisions, role-maps,
groups, disables, logs out, and requires TOTP for users through Keycloak's Admin API.
The event worker consumes the same outbox used by the API and alert bridge, so source
events can be replayed without creating duplicate effects.
