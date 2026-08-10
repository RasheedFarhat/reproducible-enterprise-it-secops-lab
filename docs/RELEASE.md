# Release integrity

The lab separates local reproducibility from release provenance.

## Local release checks

```bash
make verify
make audit-verify
make release-check
make evidence
```

The evidence pack records the policy version, event ledger, policy decisions, scanner
metadata, per-record evidence files, a chronological timeline, and SHA-256 checksums.
`make audit-verify` validates the application-level audit hash chain.

## GitHub release workflow

`.github/workflows/release.yml` runs for a `v*` tag or by manual dispatch. It builds a
multi-architecture image for `linux/amd64` and `linux/arm64`, publishes it to GHCR,
generates a CycloneDX SBOM with the pinned Syft image, and creates GitHub artifact
attestations for the image and SBOM.

The workflow uses least-privilege permissions and full commit-SHA action references.
Attestation verifies build provenance; it does not prove that the image is free of
vulnerabilities. The release still requires image scanning, dependency review, and
the lab's own policy checks.

## Verification by a consumer

For a published image, record its immutable digest and verify the attestation with:

```bash
gh attestation verify oci://ghcr.io/rasheedfarhat/reproducible-enterprise-it-secops-lab \
  -R RasheedFarhat/reproducible-enterprise-it-secops-lab
```

GitHub also supports downloading the attestation bundle and trusted roots for offline
verification. The exact command and bundle must be kept with the release evidence;
never treat a mutable tag as the release identity.

## Boundaries

The published image and evidence are synthetic portfolio artifacts. No production
credentials, real endpoint actions, or claims of certification are part of this release.
