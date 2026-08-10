# Runbooks

## Start the core lab

```bash
make doctor
make lab-up
make seed
```

Open the control-plane health endpoint at `http://127.0.0.1:18081/health` and the
Keycloak console at `http://127.0.0.1:18080`.

Open the case explorer at `http://127.0.0.1:18081/`. It is a read-only presentation
of the same trace data returned by `/v1/traces/<correlation-id>`.

The local development realm uses `admin/admin` for the Keycloak admin console and
seeded demonstration passwords documented in `config/keycloak/meridian-realm.json`.
These are intentionally non-production credentials.

## Run scenarios

```bash
make scenario NAME=joiner-mover-leaver
make scenario NAME=vulnerability
make evidence
make audit-verify
make metrics
```

To inspect a single causal chain:

```bash
make case CORRELATION=endpoint-known-suspicious
```

To exercise review and emergency access controls:

```bash
python3 -m lab.cli access-review quarterly-privileged-access
python3 -m lab.cli break-glass request "synthetic incident response test"
```

To run the lightweight endpoint agent directly against the local database:

```bash
python3 -m lab.endpoint
```

For the security profile:

```bash
make lab-down PROFILE=core
make lab-up PROFILE=security
make scenario NAME=suspicious-endpoint PROFILE=security
```

`make lab-up PROFILE=security` generates the local Wazuh certificates before the
containers start. If the security profile fails, inspect `docker compose --profile
security logs wazuh-certs wazuh.indexer wazuh.manager` before retrying.

For an actual scanner pass (requires the scanner profile and network access to the
pinned image/database sources):

```bash
make lab-up PROFILE=scanner
make scanner-scan
make scanner-ingest SCAN_FILE=artifacts/scans/python-3.12-slim.grype.json
```

This writes a CycloneDX SBOM, a Grype JSON report, and scanner version metadata under
`artifacts/scans/`. The offline vulnerability scenario remains the deterministic CI
path; a scanner report must include its database version and capture time before it is
treated as remediation evidence.

## Replay a source event

The event ledger and outbox support explicit replay without a message broker. Use the
CLI or POST an envelope to `/v1/events`; duplicate source IDs and idempotency keys are
recorded as duplicates and cannot create another ticket or containment action.

```bash
make worker
```

## Investigate a denied containment attempt

1. Query the evidence pack’s `audit.json`.
2. Find `action=containment_execute` with `outcome=denied`.
3. Follow its correlation ID through `changes.json`, `approvals.json`, and
   `evidence.json`.
4. Confirm that the later successful action has an independent approval.

## Reset local state

`make clean` removes only `.lab/`, `artifacts/`, and generated reports. Docker volumes
are preserved unless `make lab-down` is followed by an explicit volume removal.
