# Version policy

Application and dependency versions are pinned in `pyproject.toml`, `Dockerfile`, and
`compose.yaml`. Image tags are intentionally visible in the repository so a reviewer
can inspect the reproducibility boundary.

| Component | Version selected for v1 | Role |
| --- | --- | --- |
| Python | 3.12 container / 3.11+ host | Control plane |
| PostgreSQL | 16 Alpine | Canonical state |
| Keycloak | 26.7.0 | OIDC, RBAC, MFA, lifecycle adapter |
| Wazuh stable profile | 4.14.6 baseline | Live security profile baseline |
| Wazuh Sigma QA | 5.0.0-beta family | Experimental native Sigma comparison |
| Grype | 0.112.0 scanner profile | Vulnerability findings |

The Wazuh profile requires its own certificate and configuration bootstrap before it
can be considered a live integration. The offline suite is the required reproducible
path; live Wazuh results must include image, configuration, and evidence hashes.

