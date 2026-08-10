#!/bin/sh
set -eu

subject="${1:-python:3.12-slim}"
out="${2:-artifacts/scans}"
mkdir -p "$out"

command -v syft >/dev/null 2>&1 || { echo "syft is required for SBOM generation" >&2; exit 1; }
command -v grype >/dev/null 2>&1 || { echo "grype is required for vulnerability scanning" >&2; exit 1; }

safe_name=$(printf '%s' "$subject" | tr '/:' '__')
syft "$subject" -o cyclonedx-json > "$out/$safe_name.sbom.json"
grype "sbom:$out/$safe_name.sbom.json" -o json > "$out/$safe_name.grype.json"
echo "Wrote $out/$safe_name.sbom.json and $out/$safe_name.grype.json"

