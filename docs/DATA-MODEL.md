# Data model

PostgreSQL is the canonical database in Compose. Offline verification uses the same
portable schema against SQLite so the control invariants can be tested without a
running service.

## Important relationships

```mermaid
erDiagram
  USERS ||--o{ DEVICES : owns
  USERS ||--o{ TICKETS : requests
  ALERTS ||--o{ ALERT_TICKET_LINKS : creates
  TICKETS ||--o{ ALERT_TICKET_LINKS : links
  CHANGES ||--o{ APPROVALS : requires
  CHANGES ||--o| CONTAINMENT_ACTIONS : executes
  VULNERABILITIES ||--o{ SCANS : observed_by
  EVIDENCE }o--|| TICKETS : supports
  EVIDENCE }o--|| CHANGES : supports
  AUDIT_EVENTS }o--|| USERS : actor
```

## Invariants

1. `events(source, event_id)` and `events(source, idempotency_key)` are unique.
2. Ticket fingerprints are unique, so replayed alerts cannot create duplicate tickets.
3. A containment action requires an approved containment change.
4. The requester cannot be the approver of the same change.
5. Evidence verification recomputes the content hash and checks expiration.
6. Audit events are append-only through the application API.
7. Vulnerability closure records both the original and remediation scan IDs.

