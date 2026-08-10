# Architecture and runtime profiles

## Design principle

The control plane owns normalized workflow state. Keycloak, Wazuh, endpoint telemetry,
and scanners are source-system adapters. This mirrors an enterprise operating model:
the source system reports an event, while the workflow layer records ownership,
approvals, actions, and evidence.

## Profiles

| Profile | Services | Purpose |
| --- | --- | --- |
| `core` | PostgreSQL, Keycloak, control plane | Identity and IT operations workflows |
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

The API is intentionally small. The CLI is the canonical deterministic demonstration
surface; the API makes the same operations inspectable over HTTP.

The default Compose control-plane runner uses deterministic actor headers for scripted
scenario execution while the lifecycle adapter provisions and disables users through
Keycloak's Admin API. The API also contains an optional JWT/JWKS verification path via
`LAB_AUTH_MODE=keycloak` for interactive OIDC demonstrations.
