# Reproducible Enterprise IT/SecOps Lab

An independent, reproducible lab for a fictional regulated fintech/SaaS company.
It demonstrates the operational chain between IT support, identity, endpoint state,
security alerts, approvals, vulnerability remediation, and audit evidence.

This is an operations lab, not a dashboard and not an AI detector.

The next-level release models a small control plane: source events enter a durable
PostgreSQL outbox, idempotent handlers create normalized cases, policy decisions gate
privileged actions, and a hash-linked audit/evidence trail supports closure.

## What it proves

- A joiner/mover/leaver request becomes identity, MFA, device, ticket, entitlement,
  and closure evidence.
- A suspicious endpoint alert becomes enrichment, an ITSM incident, an approval-gated
  containment change, and a traceable evidence record.
- A vulnerability finding becomes an affected asset, remediation ticket, patch, rescan,
  and fresh closure evidence.
- Duplicate events are idempotent.
- Unauthorized actions are denied and audited.
- Stale evidence cannot become verified.
- Configuration drift is detectable.
- Sigma migration quality can be measured instead of described vaguely.
- A Wazuh event can automatically become an alert, enrichment, ticket, change, action,
  and evidence chain without the scenario runner creating those records directly.
- Audit records are hash-linked and evidence packs include JSONL timelines, per-record
  evidence files, checksums, policy decisions, and metrics.
- Access reviews and short-lived break-glass access are modeled as first-class workflows.

All tenants, users, events, vulnerabilities, and containment actions are synthetic.
Containment updates a simulated device state only; it never modifies the host or a
real network.

## Quick start

The offline verification path requires only Python 3.11+:

```bash
make verify
make evidence
```

The lightweight Core profile uses Docker, PostgreSQL, and Keycloak:

```bash
make lab-up
make seed
make scenario NAME=joiner-mover-leaver
make scenario NAME=vulnerability
make metrics
make audit-verify
make evidence
```

The case explorer is available at [http://localhost:18081/](http://localhost:18081/)
when the Core profile is running. Live API calls use Keycloak OIDC in Docker; offline
CLI verification remains deterministic and does not require a running identity provider.

The Wazuh profile is intentionally separate because it is resource-heavy:

```bash
make lab-up PROFILE=security
make seed
make scenario NAME=suspicious-endpoint PROFILE=security
make verify-live PROFILE=security
```

The current Wazuh Docker guidance supports ARM64 but lists 8 GB RAM as the minimum
for a single-node stack. Do not run all profiles simultaneously on a constrained
host.

## Architecture

```mermaid
flowchart LR
  User["Human operator"] --> KC["Keycloak\nOIDC · groups · roles · MFA"]
  KC --> API["Python control plane\nAPI · CLI · policy engine"]
  API --> PG[("PostgreSQL\ncanonical lab state")]
  PG --> Outbox["Event ledger + outbox\nretries · dead letters · replay"]
  Outbox --> API
  Agent["Lightweight endpoint agent"] --> API
  Wazuh["Wazuh security profile"] --> Bridge["Alert bridge"] --> API
  Scan["Grype/Syft scanner"] --> API
  API --> Pack["Evidence pack\nchain · checksums · timeline · report"]
  API --> ITSM["Native ITSM workflow\ntickets · SLAs · changes · approvals"]
```

## Repository map

| Path | Purpose |
| --- | --- |
| `lab/` | Control plane, workflows, outbox worker, policy, evidence, API, CLI, and verification |
| `tests/` | Offline invariants and workflow regression tests |
| `rules/sigma/` | Independently authored Sigma-shaped migration corpus |
| `policies/` | Rego policy bundle and policy tests mirrored by the portable evaluator |
| `fixtures/scans/` | Independently authored Grype ingestion fixture |
| `config/keycloak/` | Deterministic realm bootstrap |
| `compose.yaml` | Core, security, scanner, and Sigma-QA profiles |
| `docs/` | Architecture, data model, threat model, runbooks, and limitations |
| `.github/workflows/` | CI and scheduled drift checks |

## Enterprise concept mapping

| Lab implementation | Enterprise concept demonstrated |
| --- | --- |
| Keycloak | Identity provider, OIDC, RBAC, MFA, group-based access |
| Native ITSM service | ITSM-style requests, incidents, SLAs, approvals, changes, KB |
| PostgreSQL | Canonical operational and audit data store |
| Lightweight endpoint agent | Endpoint inventory, heartbeat, patch state |
| Wazuh | Host security monitoring and alert production |
| Grype/Syft | Vulnerability and SBOM workflow |
| PostgreSQL outbox | Event processing, retries, dead-letter handling, and replay |
| Rego policy bundle | Reviewable authorization and separation-of-duties contract |

The project does not claim ServiceNow, Okta, Intune, Active Directory, Microsoft 365,
or production experience with any other vendor not actually used here.

## Scenarios and reports

`make verify` runs deterministic tests for:

- RBAC and MFA denials.
- Approval gates and self-approval prevention.
- Duplicate event and duplicate ticket handling.
- Alert-to-ticket traceability.
- Stale evidence rejection.
- Vulnerability closure only after a fresh rescan.
- Benign baseline measurement.
- Sigma compatibility parity.
- Event dispatch, outbox completion, audit-chain verification, and tamper rejection.
- Access review and break-glass approval workflows.
- Sigma replay precision/recall against the synthetic corpus.

`make evidence` writes a machine-readable pack and `report.md` under
`artifacts/evidence/<timestamp>/`. It is designed to answer: “What happened, who
approved it, what changed, and what evidence supports closure?” The pack includes
`manifest.json`, `checksums.txt`, `timeline.json`, `events.jsonl`, per-record evidence
files, policy decisions, and bounded synthetic metrics.

For release builds, see [`docs/RELEASE.md`](docs/RELEASE.md) for image digests, SBOMs,
GitHub artifact attestations, and offline verification expectations.

See [`docs/MEASUREMENTS.md`](docs/MEASUREMENTS.md) for a bounded validation record and
the distinction between synthetic CI measurements and live scanner output.

## Limitations

Read [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) before interpreting results. This
repository demonstrates workflow controls over synthetic data. It is not a production
deployment, independent benchmark, compliance certification, or claim of detection
accuracy in a real environment.
