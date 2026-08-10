# Limitations and non-production boundaries

- All users, endpoint states, security events, and vulnerability findings are synthetic.
- The endpoint agent is a lab simulator, not a production EDR or MDM agent.
- The native ITSM service is intentionally smaller than ServiceNow, GLPI, or Zammad.
- The security profile is resource-heavy and may be slow or unavailable on an 8 GB host.
- The containment adapter does not modify real networks or hosts.
- Offline Sigma parity is a semantic harness, not proof that every Wazuh release behaves
  identically in a live deployment.
- False-positive measurements describe only the committed synthetic corpus.
- Evidence hashes prove integrity of the captured artifact, not truth of the underlying
  event.
- Keycloak realm credentials are development-only.
- No result should be interpreted as regulatory compliance certification.

