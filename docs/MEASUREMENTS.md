# Measured validation results

These are reproducibility measurements from a local ARM64 validation run on 2026-08-10.
They describe this synthetic lab corpus and are not production accuracy, compliance, or
performance claims.

| Check | Result |
| --- | ---: |
| Offline unit/workflow tests | 6 passed |
| Required offline scenarios | 3 passed |
| Additional control-plane workflows | Access review and break-glass passed |
| Event-to-effect dispatch | Wazuh fixture produced alert, enrichment, and one ticket |
| Outbox processing | 0 dead-letter events in offline verification |
| Audit hash-chain verification | Valid |
| Evidence tamper test | Rejected by content hash mismatch |
| Tickets in the seeded scenario pack | 3 |
| Benign baseline alerts | 1 |
| Containment actions | 1 synthetic isolation |
| Independent approvals used | 1 |
| Denied policy attempts recorded | At least 1 |
| Sigma rules compiled | 3/3 |
| Offline normalized Sigma parity | 3/3 (100%) |
| Sigma replay corpus | 6 cases; 0 false positives; 0 false negatives |
| Live Wazuh alert lines ingested by bridge | 5 |
| Live Grype/Syft SBOM components | 2,746 |
| Live Grype JSON matches | 202 |

The live scanner result is intentionally time-bound: its vulnerability database version,
database URL/checksum metadata, image reference, and capture time are in the generated
`artifacts/scans/` files. Run `make scanner-scan` again when reproducing it. A Grype
match is a finding, not proof of exploitability; a missing match is not proof of
remediation.

The offline verification suite is the stable CI gate. It proves the workflow invariants
against deterministic fixtures: unauthorized actions are denied, containment requires an
independent approval, duplicate events are idempotent, stale evidence is rejected, the
benign baseline does not create an incident, and alert-to-ticket links remain traceable.
