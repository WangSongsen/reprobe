#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
if [[ "$#" != 1 ]]; then
  echo 'usage: stage.sh <new-package-directory>' >&2
  exit 2
fi

mkdir -- "$1"
stage="$(cd -- "$1" && pwd)"

# Vendor the SDK's runtime dependencies from the repository's npm ci tree.
node --input-type=module - "$repo" "$stage" <<'NODE'
import { cpSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const [repo, stage] = process.argv.slice(2);
const readJSON = (file) => JSON.parse(readFileSync(join(repo, file), 'utf8'));
const { packages } = readJSON('package-lock.json');
const pending = new Set(['@chaitin-ai/octobus-sdk']);
const copied = new Set();

for (const name of pending) {
  const path = `node_modules/${name}`;
  const locked = packages[path];
  const installed = readJSON(`${path}/package.json`);
  if (installed.version !== locked?.version) {
    throw new Error(`Installed dependency does not match the root lock: ${name}`);
  }
  cpSync(join(repo, path), join(stage, path), { recursive: true });
  copied.add(name);
  for (const dependency of Object.keys(locked.dependencies ?? {})) {
    if (!copied.has(dependency)) pending.add(dependency);
  }
}
NODE

cp "$here/package.json" "$here/service.json" "$stage/"
cp -R "$here/bin" "$here/proto" "$stage/"
mkdir "$stage/fixtures"
cp "$repo/tests/fixtures/domain/"{task,evidence}.json "$repo/knowledge/rules.json" "$stage/fixtures/"
(
  cd "$repo"
  GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off go build -trimpath -o "$stage/bin/reprobe-review" ./cmd/reprobe-review
)
