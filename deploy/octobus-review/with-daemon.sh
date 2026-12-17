#!/usr/bin/env bash
set +x
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
test_node() { env -i PATH="$PATH" node "$@"; }

platform="$(test_node -p 'process.platform + "-" + process.arch')"
octobus="${REPROBE_REVIEW_OCTOBUS_BIN:-$repo/node_modules/@chaitin-ai/octobus-$platform/bin/octobus}"
if [[ "$octobus" != /* ]]; then
  octobus="$PWD/$octobus"
fi
method='reprobereview.v1.EvidenceReviewService/Review'
tamper=''
case "${1:-}" in
  --tamper=evidence|--tamper=rules) tamper="${1#--tamper=}"; shift ;;
esac
if [[ "$#" == 0 ]]; then
  echo 'usage: with-daemon.sh [--tamper=evidence|--tamper=rules] command [args...]' >&2
  exit 2
fi
if [[ ! -x "$octobus" || "$(env -i PATH="$PATH" "$octobus" version | head -n 1)" != 'version: v0.11.0' ]]; then
  echo 'with-daemon.sh requires OctoBus v0.11.0' >&2
  exit 2
fi
command -v protoc > /dev/null || { echo 'protoc is required for offline import' >&2; exit 2; }

umask 077
tmp="$(mktemp -d /tmp/reprobe-review.XXXXXXXX)"
pid=''
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

env -u NODE_OPTIONS "$here/stage.sh" "$tmp/package"
if [[ -n "$tamper" ]]; then
  # Add trailing whitespace so the changed fixture is still valid JSON.
  printf '\n' >> "$tmp/package/fixtures/$tamper.json"
fi

# The pinned daemon logs the requested address rather than the bound address
# when asked to use port 0. Pick a fresh loopback port before starting it.
port="$(test_node --input-type=module - <<'NODE'
import { createServer } from 'node:net';

const server = createServer();
server.on('error', (error) => {
  console.error(`disposable review daemon cannot bind loopback: ${error.code}`);
  process.exitCode = 1;
});
server.listen(0, '127.0.0.1', () => {
  console.log(server.address().port);
  server.close();
});
NODE
)"
addr="127.0.0.1:$port"
admin="$(test_node -p "require('node:crypto').randomBytes(32).toString('hex')")"
test_node -p "require('node:crypto').randomBytes(32).toString('hex')" > "$tmp/capset.token"

# Runtime hardening is off for the worker subprocess. Give OctoBus only the
# environment needed for this disposable run and keep its cwd in private state.
(
  cd "$tmp"
  exec env -i PATH="$PATH" TMPDIR="$tmp" OCTOBUS_BOOTSTRAP_ADMIN_TOKEN="$admin" \
    npm_config_cache="$tmp/npm-cache" npm_config_userconfig="$tmp/npmrc" \
    npm_config_globalconfig="$tmp/npm-globalrc" \
    "$octobus" --addr "$addr" serve --data-dir "$tmp/data" \
    --http-header-forward= --runtime-hardening off
) > "$tmp/daemon.log" 2>&1 &
pid=$!

octo() (
  cd "$tmp"
  env -i PATH="$PATH" TMPDIR="$tmp" OCTOBUS_ADMIN_TOKEN="$admin" \
    "$octobus" --addr "$addr" "$@"
)

ready=false
for ((attempt=0; attempt<50; attempt++)); do
  kill -0 "$pid" 2>/dev/null || break
  if octo status > /dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 0.1
done
if [[ "$ready" != true ]]; then
  sed -n '/operation not permitted\|permission denied\|address already in use/p' "$tmp/daemon.log" >&2
  echo 'disposable review daemon failed to become ready' >&2
  exit 1
fi

octo service import evidence-review "$tmp/package" --build never --offline >/dev/null
octo instance create evidence-review --service evidence-review --runtime-mode on-demand >/dev/null
octo capset create evidence-review --name 'Evidence review' >/dev/null
octo capset add-token evidence-review test --token-file "$tmp/capset.token" >/dev/null
octo capset add-instance evidence-review evidence-review --no-all-methods >/dev/null
octo capset select-method evidence-review evidence-review "$method" >/dev/null
octo catalog evidence-review --connect --json > "$tmp/catalog.json"

env -u OCTOBUS_ADMIN_TOKEN -u OCTOBUS_BOOTSTRAP_ADMIN_TOKEN \
  REPROBE_REVIEW_ADDR="$addr" REPROBE_REVIEW_TOKEN_FILE="$tmp/capset.token" \
  REPROBE_REVIEW_CATALOG_FILE="$tmp/catalog.json" "$@"
