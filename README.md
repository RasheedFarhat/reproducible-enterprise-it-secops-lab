<h1 align="center">Control Plane</h1>

<p align="center">
  <strong>Trace every change. Prove every action.</strong>
</p>

<p align="center">
  A reproducible, approval-gated IT and security operations environment for the messy middle between identity, endpoints, alerts, remediation, and audit evidence.
</p>

<p align="center">
  <a href="https://github.com/RasheedFarhat/control-plane/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://github.com/RasheedFarhat/control-plane/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="https://github.com/RasheedFarhat/control-plane/security/code-scanning"><img src="https://img.shields.io/badge/CodeQL-enabled-2ea44f.svg?logo=github&logoColor=white" alt="CodeQL enabled"></a>
  <a href="https://github.com/RasheedFarhat/control-plane/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-2ea44f.svg" alt="MIT license"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11%2B-3776ab.svg?logo=python&logoColor=white" alt="Python 3.11 or newer"></a>
  <img src="https://img.shields.io/badge/reproducibility-offline--first-6f42c1.svg" alt="Offline-first reproducibility">
</p>

<p align="center">
  <img src="assets/readme/stack.svg" alt="Technology stack: Python, Docker Compose, PostgreSQL, Keycloak, Wazuh, Grype, Syft, and GitHub Actions">
</p>

<p align="center">
  <a href="#quick-start">Run it</a> ·
  <a href="#the-three-minute-proof">See the proof path</a> ·
  <a href="docs/DEMO.md">Open the demo guide</a> ·
  <a href="docs/architecture.md">Read the architecture</a> ·
  <a href="docs/RUNBOOKS.md">Use the runbooks</a>
</p>

> **Research boundary:** Every user, device, alert, vulnerability, approval, and containment action is synthetic. This repository is a local learning environment, not a production deployment or compliance certification.

## The goal

Most IT and security work is not a single tool. It is a chain of handoffs:

~~~text
request -> identity -> MFA -> endpoint state -> ticket -> alert -> approval -> action -> evidence
~~~

This lab makes that chain executable and inspectable.

The fictional organization is a regulated fintech and SaaS company. A lifecycle request can change a user's identity, entitlements, device assignment, ITSM ticket, security posture, and closure evidence. A suspicious endpoint can produce a Wazuh alert, an enriched case, an approval-gated containment proposal, a simulated isolation action, and a verifiable audit trail.

The project is intentionally more than a dashboard. It demonstrates how to operate the boundary between IT support, identity, endpoint telemetry, security operations, vulnerability management, approvals, and compliance evidence.

## Why I built it

I wanted a controlled learning environment that develops operational reasoning, not only interface work or isolated detections. The useful question is not simply whether an alert exists. It is:

> What happened, who acted, who approved it, what changed, and what evidence supports closure?

The lab answers that question with deterministic data, explicit policy decisions, relational constraints, idempotent event handling, fresh evidence requirements, and an evidence pack that can be inspected after the workflow completes.

For a reviewer, the repository demonstrates:

- How an employee lifecycle request becomes identity, MFA, device, ticket, entitlement, and closure evidence.
- How a security alert becomes triage, enrichment, ownership, approval, simulated containment, and closure.
- How a vulnerability finding becomes remediation, patch state, rescan, and fresh evidence.
- How unauthorized, duplicate, stale, self-approved, expired, and rejected actions are denied and recorded.
- How the same workflow can be reproduced offline, in Docker, and in CI.

## The three-minute proof

| Scenario | Trigger | Control being demonstrated | Evidence produced |
| --- | --- | --- | --- |
| Joiner, mover, leaver | Lifecycle request | MFA, role mapping, entitlement changes, offboarding completeness | Identity, device, ticket, audit, and closure records |
| Suspicious endpoint | Wazuh event | Alert enrichment, independent approval, simulated containment | Alert, ticket, change, approval, action, and post-action evidence |
| Vulnerability remediation | Grype finding | Affected asset ownership, remediation change, fresh rescan | SBOM metadata, scanner version, finding, patch, rescan, and closure evidence |

## Quick start

The offline path needs only Python 3.11 or newer:

~~~bash
make verify
make evidence
~~~

The lightweight Core profile adds PostgreSQL, Keycloak, the control plane, the event worker, and the endpoint simulator:

~~~bash
make lab-up
make seed
make scenario NAME=joiner-mover-leaver
make scenario NAME=vulnerability
make metrics
make audit-verify
make evidence
~~~

Open the local case explorer at [http://localhost:18081/](http://localhost:18081/).

The security profile is deliberately separate because Wazuh is resource-heavy:

~~~bash
make lab-up PROFILE=security
make seed
make scenario NAME=suspicious-endpoint PROFILE=security
make verify-live PROFILE=security
~~~

Only one Docker profile should be active on a constrained machine. The offline suite does not require Docker, Wazuh, internet access, or a running identity provider.

For the complete walkthrough, see [docs/DEMO.md](docs/DEMO.md).

## Operational chain

![Case explorer showing the endpoint-known-suspicious correlation thread: a valid audit chain, counts for events, alerts, tickets, changes, and evidence, a trace timeline beginning with the Wazuh event, and a sidebar reporting one verified closure proof and two policy denials](assets/readme/case-explorer.png)

The case explorer is served by the control plane itself at [http://localhost:18081/](http://localhost:18081/). A correlation ID is the spine of a case, so the source event, the alert, the ticket, the change, the approval, and the closure evidence all resolve to one inspectable thread. Denials stay in the thread rather than disappearing, which is why the sidebar reports them as a first-class number.

The same case reads the same way from the command line, and this run reproduces from a fresh SQLite database with no Compose stack running:

![Terminal session showing the suspicious-endpoint scenario: containment denied without an approval, self-approval denied, an independent approver approving the change, containment executing, and the audit chain verifying as valid](assets/readme/scenario-run.png)

That trace is the central design choice. Containment is denied while no valid approval exists, the requester is denied when trying to approve their own change, a second identity approves it, and only then does the action execute. Every one of those decisions is a hash-chained audit record, so a case is not closed because a command returned successfully. It is closed when the required state transition happened, the authorization boundary allowed it, and fresh evidence supports the result.

~~~mermaid
flowchart LR
  Request["Request or source event"] --> Normalize["Normalize and correlate"]
  Normalize --> State["PostgreSQL canonical state"]
  State --> Policy["Policy decision"]
  Policy -->|allowed| Action["Workflow action"]
  Policy -->|denied| Audit["Denied audit event"]
  Action --> Evidence["Fresh evidence"]
  Evidence --> Closure["Verified closure"]
  Action --> Audit
  Audit --> Pack["Evidence pack"]
  Closure --> Pack
~~~

## Architecture

~~~mermaid
flowchart LR
  Human["Human operator"] --> Keycloak["Keycloak\nOIDC, groups, roles, TOTP"]
  Keycloak --> API["Python control plane\nAPI, CLI, workflows, policy"]
  API --> PostgreSQL[("PostgreSQL\ncanonical lab state")]
  PostgreSQL --> Outbox["Event ledger and outbox\nretries, dead letters, replay"]
  Outbox --> Worker["Event worker"]
  Worker --> API
  Endpoint["Lightweight endpoint agent"] --> API
  Wazuh["Wazuh security profile"] --> Bridge["Alert bridge"] --> API
  Scanner["Grype and Syft"] --> API
  API --> ITSM["Native ITSM workflow\ntickets, SLAs, changes, approvals"]
  API --> Evidence["Evidence pack\ntimeline, hashes, report, metrics"]
~~~

The control plane owns normalized workflow state. Keycloak, Wazuh, endpoint telemetry, and scanners act as source-system adapters. PostgreSQL stores the canonical lab records, including correlation IDs, external identifiers, policy decisions, tickets, changes, approvals, audit events, and evidence verification state.

The default <code>core</code> profile is intentionally small. <code>security</code> and <code>scanner</code> are optional profiles that can be started one at a time. See [docs/architecture.md](docs/architecture.md) for service boundaries and runtime profiles.

## Tools and why they are here

| Tool | What I use it for | Why I chose it | What the repository proves |
| --- | --- | --- | --- |
| Python | Control plane, CLI, API, adapters, tests | Small, readable, easy to run on a constrained machine | Workflow logic, policy enforcement, evidence generation, and deterministic verification |
| PostgreSQL | Canonical state, event ledger, outbox, audit records | Relational constraints make idempotency and traceability explicit | Source event uniqueness, ticket fingerprints, evidence metadata, and durable state |
| Docker Compose | Local service profiles | Reproducible service boundaries without requiring a large platform | Core, security, scanner, and full runtime profiles |
| Keycloak | OIDC, groups, roles, and TOTP MFA | Concrete identity-provider behavior with an importable realm | Role transitions, MFA requirements, service accounts, and authorization checks |
| Native ITSM workflow | Tickets, priorities, SLAs, approvals, changes, and knowledge entries | Keeps the default stack lightweight and PostgreSQL-backed | ITSM concepts without claiming experience with products not used here |
| Endpoint agent | Inventory, heartbeat, patch state, and simulated isolation | Provides endpoint posture without Fleet or a production agent | Device ownership, patch evidence, baselines, and allowlisted containment state |
| Wazuh | Security monitoring and alert production | Demonstrates a real security telemetry path in an optional profile | Alert ingestion, normalization, enrichment, ticket linkage, and live verification |
| Grype and Syft | Vulnerability findings and SBOM metadata | Fits container and filesystem workflows and records scanner context | Finding-to-asset-to-remediation-to-rescan evidence |
| GitHub Actions | Tests, CodeQL, image builds, SBOMs, and attestations | Makes reproducibility visible to a public repository visitor | Offline checks, pinned actions, AMD64 and ARM64 builds, and release provenance |
| Rego and portable policy evaluation | Authorization and separation of duties | Makes policy reviewable while preserving an offline fallback | Denials, self-approval prevention, MFA gates, and independent approval rules |
| Mermaid | Architecture and workflow diagrams | Renders directly in GitHub Markdown | A readable system view without a proprietary diagram tool |

## How I learned this stack

I learned it by building the smallest useful slice first, then adding one operational boundary at a time:

1. I started with deterministic workflow tests and a local data model so the important rules could be checked without Docker.
2. I added PostgreSQL as the canonical operational store, then used constraints and correlation IDs to make duplicate events visible and safe to replay.
3. I introduced Keycloak for OIDC, groups, roles, and TOTP MFA, and kept authorization in the control plane instead of assuming that a UI would enforce it.
4. I added the endpoint agent, Wazuh bridge, and scanner adapters only after the core lifecycle and evidence rules were testable.
5. I documented each boundary with runbooks, a threat model, a data model, limitations, and measured results.
6. I used GitHub Actions, pinned dependencies, multi-architecture builds, SBOMs, and attestations to make the project reproducible for someone who did not build it with me.

The learning method is part of the project: read official documentation, build a narrow integration, write the failure-mode test, record the limitation, and only then add the next system.

## What verification proves

Run the offline gate with:

~~~bash
make verify
make lint
make release-check
~~~

The verification suite covers:

- RBAC and MFA denials.
- Approval gates and self-approval prevention.
- Expired and revoked approval rejection.
- Duplicate event and duplicate ticket handling.
- Alert-to-ticket traceability.
- Stale evidence rejection.
- Vulnerability closure only after a fresh rescan.
- Benign baseline measurement.
- Event dispatch, outbox completion, audit-chain verification, and tamper rejection.
- Access review and break-glass approval workflows.
- Configuration drift detection.

Two implementations enforce one authorization contract. `lab/policy.py` is the default runtime
evaluator so the offline gate needs no external binary; `policies/authorization.rego` is the same
contract in Rego. `tests/test_policy_parity.py` evaluates a 2,092-case matrix through both and
fails on any disagreement, and CI re-runs the whole suite with `LAB_POLICY_ENGINE=opa` so Rego is
an enforcement path rather than documentation:

~~~bash
make policy-test                      # opa check + opa test
LAB_POLICY_ENGINE=opa make test       # every decision routed through Rego
~~~

Three scenarios cannot produce a rate. `make corpus` generates a seeded synthetic corpus of
hundreds of events, pushes it through the real ingest and authorization paths, and reports what
actually happened, including duplicate rejection, dead-letter, benign-routing, and denial-by-reason
counts:

~~~bash
make corpus                           # JSON
make corpus MARKDOWN=1                # the docs/MEASUREMENTS.md table
make corpus COUNT=2000 SEED=7         # any size, deterministic per seed
~~~

The suite runs on SQLite by default and against PostgreSQL when `LAB_TEST_DATABASE_URL` is set,
which is what the `postgres` CI job does, so the portability claim is tested rather than asserted:

~~~bash
LAB_TEST_DATABASE_URL=postgresql://lab:lab@127.0.0.1:5432/lab make test
~~~

<code>make evidence</code> writes a machine-readable pack under <code>artifacts/evidence/&lt;timestamp&gt;/</code>:

~~~text
manifest.json
timeline.json
events.jsonl
tickets.json
approvals.json
changes.json
evidence/
checksums.txt
report.md
~~~

The report is designed to answer:

| Audit question | Evidence path |
| --- | --- |
| What happened? | Correlated event envelope and chronological timeline |
| Who initiated it? | Human or service actor, source, and correlation ID |
| Who approved it? | Approval record, role, timestamp, and separation-of-duties check |
| What changed? | State transition, change record, and action output |
| Which records are linked? | Alert, device, ticket, approval, change, and evidence identifiers |
| Is closure supported? | Freshness status, content hash, producer, capture time, and verification decision |
| Were bad attempts recorded? | Denied policy decisions, duplicate replays, and rejected evidence |

See [docs/MEASUREMENTS.md](docs/MEASUREMENTS.md) for the current bounded validation record. Those results describe this synthetic corpus and are not production accuracy, compliance, or performance claims.

## Guides by reader

| If you want to... | Start here |
| --- | --- |
| Run the project quickly | [docs/DEMO.md](docs/DEMO.md) and the Quick Start above |
| Understand the system | [docs/architecture.md](docs/architecture.md), [docs/DATA-MODEL.md](docs/DATA-MODEL.md), and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| Operate a scenario | [docs/RUNBOOKS.md](docs/RUNBOOKS.md) |
| Validate release integrity | [docs/RELEASE.md](docs/RELEASE.md) and [docs/VERSIONS.md](docs/VERSIONS.md) |
| Understand limitations | [docs/LIMITATIONS.md](docs/LIMITATIONS.md), [SECURITY.md](SECURITY.md), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |
| Inspect the implementation | [lab/](lab/), [tests/](tests/), [policies/](policies/), and [compose.yaml](compose.yaml) |

## Enterprise concept mapping

| Control Plane implementation | Enterprise concept demonstrated |
| --- | --- |
| Keycloak | Identity provider, OIDC, RBAC, MFA, and group-based access |
| Native ITSM service | ITSM-style requests, incidents, SLAs, approvals, changes, and knowledge base |
| PostgreSQL | Canonical operational and audit data store |
| Lightweight endpoint agent | Endpoint inventory, heartbeat, patch state, and device action adapter |
| Wazuh | Host security monitoring and alert production |
| Grype and Syft | Vulnerability and SBOM workflow |
| PostgreSQL outbox | Event processing, retries, dead-letter handling, and replay |
| Rego policy bundle | Reviewable authorization and separation-of-duties contract |

The project does not claim ServiceNow, Okta, Intune, Active Directory, Microsoft 365, or production incident-response experience. It demonstrates the underlying concepts using tools that are actually present in this repository.

## Boundaries and limitations

Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before interpreting results.

- All users, devices, endpoint states, security events, and vulnerabilities are synthetic.
- The endpoint agent is a lab simulator, not a production EDR or MDM agent.
- The native ITSM workflow is intentionally smaller than ServiceNow, GLPI, or Zammad.
- Wazuh is resource-heavy and optional on constrained hosts.
- Containment changes a simulated device state and never modifies a real host or network.
- False-positive measurements describe only the committed synthetic corpus.
- Evidence hashes prove artifact integrity, not truth of the underlying event.
- Development credentials must never be reused outside this lab.
- No result is a regulatory certification.

## License and security

The application code and original lab fixtures are available under the [MIT License](LICENSE). Security concerns should follow [SECURITY.md](SECURITY.md). This repository is intended for local, synthetic learning, research, and controlled experimentation.
