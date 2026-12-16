#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export GOTOOLCHAIN=local GOWORK=off GOENV=off GOFLAGS=
unset NODE_OPTIONS NODE_PATH

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
[[ $(uname -sm) == 'Darwin arm64' ]] || fail 'Only Darwin arm64 host binaries have been verified'
check_sha() {
    local file=$1 expected=$2
    [[ -f "$file" && $(shasum -a 256 "$file" | cut -d' ' -f1) == "$expected" ]] || fail "missing or mismatched artifact: $file"
}
check_sha "$(command -v go)" 95649cb14581fc4c0e9e164a3040f5591f827b83699df97fcba1d6b8e06286aa
node_bin=$(command -v node)
check_sha "$node_bin" 20a18709f0154d668f1bd6f6ea8c2a7ae001447b4b2c339732f22e57a8767a55
check_sha "$(command -v buf)" e911a56bc976944429e4435e754a7bcd2431354e797be622eeed891611f2664c
check_sha "$(command -v gitleaks)" c75ea6f594e0a857efa1220fa08088b55e1465a32ab00cfc7aa2ec64cec031fe
check_sha "${AGENT_COMPOSE_ARCHIVE:-.reprobe/agent-compose-v2612.4.0.tgz}" cd953bbbc15253e69a17b30bacda1be55aeb0ba44565147275bbe75de1011608
check_sha "${MEDIAMTX_ARCHIVE:-.reprobe/mediamtx_v1.22.1_linux_arm64.tar.gz}" 8e87db9faa4f875a1edbae708cfc817ded30ea24a0a249a7f30ae46015d53bf7
[[ $("$node_bin" -v) == v24.14.0 ]] || fail 'Node 24.14.0 required'
[[ $(buf --version) == 1.76.0 ]] || fail 'Buf 1.76.0 required'
[[ $(gitleaks version) == 8.24.2 ]] || fail 'Gitleaks 8.24.2 required'
grep -Fqx 'SDK decision: local use only, unmodified and replaceable.' THIRD_PARTY_NOTICES || fail 'SDK decision missing'

# Hash a private snapshot. Extract only the bytes just verified and always
# invoke that CLI with the verified Node, independent of PATH's npm.
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp -- "${NPM_ARCHIVE:-.reprobe/npm-11.12.1.tgz}" "$tmp/npm.tgz"
npm_integrity=$("$node_bin" -e 'console.log(require("node:crypto").createHash("sha512").update(require("node:fs").readFileSync(process.argv[1])).digest("base64"))' "$tmp/npm.tgz")
[[ "$npm_integrity" == zcoUuF1kezGSAo0CqtvoLXX3mkRqzuqYdL6Y5tdo8g69NVV3CkjQ6ZBhBgB4d7vGkPcV6TcvLi3GRKPDFX+xTA== ]] || fail 'npm archive integrity mismatch'
tar -xzf "$tmp/npm.tgz" -C "$tmp"
npm_cli="$tmp/package/bin/npm-cli.js"
[[ $("$node_bin" "$npm_cli" --version) == 11.12.1 ]] || fail 'npm 11.12.1 required'

"$node_bin" scripts/check-locks.mjs
[[ $(go env GOVERSION) == go1.26.12 ]] || fail 'Go 1.26.12 required'
go mod download all
go mod verify
# Download can update module files. Reject changes before running tools.
"$node_bin" scripts/check-locks.mjs
[[ $(go tool protoc-gen-go --version) == 'protoc-gen-go v1.36.12' ]] || fail 'protoc-gen-go mismatch'
[[ $(go tool protoc-gen-connect-go --version) == '1.21.1' ]] || fail 'protoc-gen-connect-go mismatch'
printf 'BLOCKED: Tasks 11 and 12 require verified linux/arm64 digests for MediaMTX and OctoBus. No image may be used.\n' >&2
case ${1:-} in
    --require-images) exit 1 ;;
    --install) "$node_bin" "$npm_cli" ci --ignore-scripts ;;
    '') ;;
    *) fail 'expected --install or --require-images' ;;
esac
printf 'PASS: local toolchain and dependency locks\n'
