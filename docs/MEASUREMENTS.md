# Measured validation results

Every number below is produced by `make corpus`, which generates a seeded synthetic corpus,
pushes it through the real ingest and authorization paths, and reports what happened. The run
is deterministic: `seed 20260810`, 600 generated events plus a replayed slice. Reproduce it with

```
make corpus
```

These figures describe a synthetic lab. They are not production accuracy, detection efficacy,
compliance, or performance claims, and the corpus was written by the same person as the code,
so it cannot demonstrate that the pipeline handles input nobody anticipated.

## Corpus run (2026-08-10, ARM64, SQLite)

| Measurement | Result |
| --- | ---: |
| Events submitted (including replays) | 675 |
| Unique events accepted | 600 |
| Duplicate envelopes rejected at ingest | 75 (11.1% of submissions) |
| Malformed events routed to dead letter | 65 (10.8% of accepted) |
| Events processed to completion | 535 |
| Alerts created | 440 |
| Benign alerts | 332 (75.5% of alerts) |
| Actionable alerts | 108 |
| Benign alerts that opened a ticket | 0 |
| Security incident tickets opened | 108 |
| Alert-to-ticket links | 108 |
| Device posture snapshots recorded | 95 |
| Privileged actions attempted | 108 |
| Privileged actions allowed | 18 |
| Privileged actions denied | 90 |
| Policy decisions recorded | 139 |
| Audit records written | 1631 |
| Audit hash chain | valid |
| Wall-clock runtime | 0.34s on sqlite |

| Denial reason | Count |
| --- | ---: |
| `device_posture_not_eligible` | 14 |
| `fresh_verified_evidence_required` | 14 |
| `required_role_missing` | 22 |
| `separation_of_duties_violation` | 15 |
| `valid_approval_missing` | 26 |

## What the numbers mean

The corpus is roughly 55% benign endpoint noise, 20% suspicious alerts, 15% posture snapshots,
and 10% input the pipeline is expected to refuse. It also replays every eighth envelope verbatim,
which is what an at-least-once delivery pipeline actually produces.

**Duplicate rejection.** Byte-identical replays are rejected at ingest on the source plus
event-ID/idempotency-key constraint, so a replayed envelope never produces a second alert or a
second ticket. Alert and ticket counts stay equal to the unique actionable-alert count.

**Dead letter.** The refusable slice is events for devices that do not exist and payloads missing
required fields. These land in `dead_letter` with the error preserved rather than being silently
dropped or partially applied, and the audit chain still verifies afterwards.

**Benign handling.** No benign alert opened a ticket. This is a property of the corpus and the
routing rule, not a detection-quality measurement: benign events are labelled benign by the
generator, so this shows the routing honours the label, not that the system can tell benign from
malicious traffic. It cannot, and does not try to.

**Denials.** Each actionable alert drives one of six deterministic attempt patterns against the
authorization gate, five of which the policy must refuse. Every denial reason in the second table
isolates a single control: a missing role, a self-approval, a containment with no valid approval,
a containment against an ineligible device posture, and a case closure without fresh verified
evidence. Across the run there were no false allows and no false denials, because each pattern's
expected verdict is fixed by construction.

**Audit chain.** The hash chain verifies across the whole corpus, not just the three scenarios.

## Policy implementation parity

`lab/policy.py` and `policies/authorization.rego` implement the same contract.
`tests/test_policy_parity.py` evaluates a 2,092-case matrix through both and fails on any
disagreement in the allow verdict or the denial-reason set. `make policy-test` runs the Rego unit
tests; CI additionally re-runs the entire suite with `LAB_POLICY_ENGINE=opa`, so Rego is exercised
as an enforcement path rather than as documentation.

## Engine coverage

The offline suite runs on SQLite. A separate CI job runs the same tests against PostgreSQL 16 via
`LAB_TEST_DATABASE_URL`, each test on its own throwaway database, so the portability claim is
tested rather than asserted.

## Scanner results are time-bound

`make scanner-scan` produces live Grype/Syft output whose vulnerability database version,
checksum metadata, image reference, and capture time are recorded in `artifacts/scans/`. Re-run it
when reproducing. A Grype match is a finding, not proof of exploitability; a missing match is not
proof of remediation.
