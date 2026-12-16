#!/usr/bin/env bash
set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
cd -- "$repo_root"

expected_version='8.24.2'
if ! version=$(gitleaks version) || [[ "$version" != "$expected_version" ]]; then
    printf 'Gitleaks %s is required. See docs/adr/0001-repository-identity-and-publication-boundary.md.\n' "$expected_version" >&2
    exit 1
fi

exec gitleaks git --pre-commit --staged --redact --config .gitleaks.toml --no-banner .
