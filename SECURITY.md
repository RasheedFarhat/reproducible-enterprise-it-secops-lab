# Security policy

This repository is a synthetic, local lab. Do not connect it to production systems,
real identity providers, real Wazuh managers, or real endpoints.

Do not commit credentials, private keys, real personal data, production logs, or
customer information. The Keycloak credentials in the development realm export are
intentionally local-only and must be changed before any shared deployment.

The sample Compose credentials (`lab/lab`, `admin/admin`, and the local Wazuh
`SecretPassword` values) are also development-only and are explicitly allowlisted in
secret scanning because they are documented synthetic lab fixtures.
