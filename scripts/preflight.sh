#!/bin/sh
set -eu

profile="${1:-core}"
architecture="$(uname -m 2>/dev/null || echo unknown)"

case "$profile" in
  core|security|scanner|sigma-qa|full) ;;
  *) echo "unknown profile: $profile" >&2; exit 2 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required for profile=$profile" >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker Engine/Desktop is not running" >&2
  exit 1
fi

echo "preflight: profile=$profile architecture=$architecture"
if [ "$profile" = "security" ] || [ "$profile" = "sigma-qa" ] || [ "$profile" = "full" ]; then
  echo "warning: $profile is intentionally resource-heavy"
fi
