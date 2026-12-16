#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."

generated=$(mktemp -d)
trap 'rm -rf -- "$generated"' EXIT

buf generate --output "$generated"
diff -ru gen "$generated/gen"
