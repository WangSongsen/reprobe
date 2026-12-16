#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$PWD
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export NPM_ARCHIVE=${NPM_ARCHIVE:-"$root/.reprobe/npm-11.12.1.tgz"}
export MEDIAMTX_ARCHIVE=${MEDIAMTX_ARCHIVE:-"$root/.reprobe/mediamtx_v1.22.1_linux_arm64.tar.gz"}
export AGENT_COMPOSE_ARCHIVE=${AGENT_COMPOSE_ARCHIVE:-"$root/.reprobe/agent-compose-v2612.4.0.tgz"}
cp -R scripts go.mod go.sum package*.json THIRD_PARTY_NOTICES "$tmp/"
cd "$tmp"
bash scripts/verify-toolchain.sh > baseline.log 2>&1 || { cat baseline.log; exit 1; }
failed=0
reject_before_generators() {
    local name=$1 diagnostic=$2 rc=0
    bash -x scripts/verify-toolchain.sh > trace 2>&1 || rc=$?
    if [[ $rc -eq 0 ]] || ! grep -Fq -- "$diagnostic" trace || grep -Eq '^\++ go tool ' trace; then
        printf 'FAIL: %s (exit=%d, generator calls=%s)\n' "$name" "$rc" "$(grep -Ec '^\++ go tool ' trace || true)"
        failed=1
    else
        printf 'PASS: %s rejected before generators\n' "$name"
    fi
}

# Removing the SDK decision must fail before either Go generator runs.
sed '/^SDK decision: local use only, unmodified and replaceable\.$/d' "$root/THIRD_PARTY_NOTICES" > THIRD_PARTY_NOTICES
reject_before_generators 'missing SDK decision' 'SDK decision missing'
cp "$root/THIRD_PARTY_NOTICES" .

# Change exactly one integrity character, keeping its format valid.
node --input-type=module - <<'JS'
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
const path = "package-lock.json";
const original = readFileSync(path, "utf8");
const integrity = JSON.parse(original).packages["node_modules/@chaitin-ai/octobus-sdk"].integrity;
assert.equal(integrity[7], "J");
const modified = original.replace(integrity, integrity.slice(0, 7) + "A" + integrity.slice(8));
assert.notEqual(modified, original);
writeFileSync(path, modified);
JS
reject_before_generators 'modified SDK lock integrity' 'sha512-AKb6eAOh/'
cp "$root/package-lock.json" .

# Repackage the real CLI with a modified entry point that still reports the pin.
mkdir npm-fixture
tar -xzf "$NPM_ARCHIVE" -C npm-fixture
printf 'console.log("11.12.1");\n' > npm-fixture/package/bin/npm-cli.js
tar -czf modified.tgz -C npm-fixture package
NPM_ARCHIVE="$tmp/modified.tgz" reject_before_generators 'same-version npm archive' 'npm archive integrity mismatch'

sed 's/^github.com\/spf13\/cobra v1.10.2 h1:D/github.com\/spf13\/cobra v1.10.2 h1:E/' "$root/go.sum" > go.sum
reject_before_generators 'unused Cobra checksum' 'go.sum integrity mismatch'
cp "$root/go.sum" .

printf '\nreplace google.golang.org/protobuf => ./untrusted\n' >> go.mod
reject_before_generators 'tool module replacement' 'go.mod integrity mismatch'
sed 's@cmd/protoc-gen-go$@cmd/other@' "$root/go.mod" > go.mod
reject_before_generators 'unexpected tool path' 'go.mod integrity mismatch'
sed 's@connectrpc.com/connect/v2 v2.0.1@connectrpc.com/connect v1.21.1@' "$root/go.mod" > go.mod
reject_before_generators 'Connect Go v1 module' 'go.mod integrity mismatch'
sed 's@connectrpc.com/connect/v2/cmd/@connectrpc.com/connect/cmd/@' "$root/go.mod" > go.mod
reject_before_generators 'Connect Go v1 tool path' 'go.mod integrity mismatch'
cp "$root/go.mod" .

for package in @connectrpc/connect @connectrpc/connect-node; do
    node --input-type=module - "$package" <<'JS'
import { readFileSync, writeFileSync } from "node:fs";
for (const path of ["package.json", "package-lock.json"]) {
  const json = JSON.parse(readFileSync(path, "utf8"));
  (json.packages?.[""] ?? json).dependencies[process.argv[2]] = "2.4.1";
  writeFileSync(path, JSON.stringify(json, null, 2) + "\n");
}
JS
    reject_before_generators "direct $package dependency" 'unexpected root dependencies'
    cp "$root/package.json" "$root/package-lock.json" .
done
exit "$failed"
