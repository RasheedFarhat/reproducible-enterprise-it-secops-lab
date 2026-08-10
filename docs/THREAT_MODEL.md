# Threat model

## Trust boundaries

| Boundary | Threat | Control |
| --- | --- | --- |
| Human/API client → control plane | Privilege abuse | Role and MFA checks in the service layer |
| Source system → event intake | Replay or spoofing | Source event IDs, idempotency keys, future HMAC adapter boundary |
| Alert → ticket | Duplicate incident creation | Stable alert fingerprints and unique links |
| Approval → change execution | Approval bypass or self-approval | Transactional approval precondition and role separation |
| Evidence → closure | Tampering or stale proof | SHA-256 manifest, source version, expiration, verification status |
| Repository → CI | Dependency/action supply-chain risk | Lockfiles, secret scans, pinned actions, image/SBOM scanning |
| Configuration → runtime | Silent drift | Configuration snapshots and explicit drift-check command |

## Non-production boundary

The containment adapter only changes a synthetic database state. It cannot invoke a
host firewall, modify a real endpoint, or disconnect a real network. Credentials in the
Keycloak realm export are local demonstration credentials and must never be reused.

## Residual risks

- The offline event intake does not prove a real Wazuh webhook’s authenticity.
- Synthetic benign baselines cannot establish field false-positive performance.
- Database administrators can bypass application-level append-only rules.
- Wazuh live startup may require more resources than the local machine can provide.
- The Sigma harness measures normalized parity; live engine parity belongs to the
  separately labeled Sigma-QA profile.

