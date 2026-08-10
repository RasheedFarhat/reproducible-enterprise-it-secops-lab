# Three-to-five-minute demo

## 0:00–0:30 — Orient the viewer

Show the README architecture and state that this is a fictional regulated fintech/SaaS
lab. Emphasize that the project demonstrates traceability and approval boundaries,
not a dashboard or a production deployment.

## 0:30–1:20 — Joiner/mover/leaver

```bash
make scenario NAME=joiner-mover-leaver
```

Point out the lifecycle ticket, independent approval, MFA-gated activation, endpoint
snapshot, identity disablement, device quarantine, and evidence verification.

## 1:20–2:20 — Suspicious endpoint

```bash
make scenario NAME=suspicious-endpoint
```

Show the denied containment audit event before approval, then the approved change and
synthetic isolation action. Highlight that the benign baseline alert is measured but
does not create a ticket. Open `http://localhost:18081/cases/endpoint-known-suspicious`
to show that the Wazuh event itself produced the alert, enrichment, and ticket.

## 2:20–3:10 — Vulnerability remediation

```bash
make scenario NAME=vulnerability
```

Show the before-scan finding, remediation ticket, approval, patched state, rescan with
zero findings, and evidence linking both scan IDs.

## 3:10–4:00 — Verification and audit answer

```bash
make verify
make evidence
make audit-verify
```

Open the generated `report.md` and case explorer. Answer: what happened, who approved
it, what changed, what policy decisions were denied, and what evidence supports closure.
Finish by showing the limitations document and the synthetic Sigma replay metrics.
