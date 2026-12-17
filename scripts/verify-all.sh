#!/usr/bin/env bash
set -euo pipefail

if ! command -v node >/dev/null; then
    printf '%s\n' 'Node is required to run the local verification profile.' >&2
    printf '%s\n' '{"profile":"local-offline","localStatus":"fail","acceptanceStatus":"blocked","checks":[{"id":"bootstrap","scope":"preinstalled Node","status":"fail","exitCode":null}],"imageAudit":null,"blockers":["verification bootstrap failed"],"exitCode":1}'
    exit 1
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
# Clear startup settings before Node can act on them.
unset NODE_OPTIONS NODE_PATH
exec node scripts/verify-all.mjs
