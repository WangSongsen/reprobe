#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# deploy/octobus/deploy.sh — idempotent OctoBus deployment for the reprobe
# rtsp-evidence capability (design 2026-12-15 §5.2, §10.1, §11.4).
#
# What it deploys (every step is safe to re-run):
#   1. stages the service package from repo sources (tsc-compiled, offline);
#   2. imports the package as service "rtsp-evidence" (import = import-or-update);
#   3. creates exactly ONE long-running instance "rtsp-evidence" (single
#      process; the in-process probe gate is only globally meaningful in a
#      single process, design §5.2);
#   4. creates capset "reprobe" whose instance exposes EXACTLY
#      reprobe.v1.RTSPEvidenceService/RetestRTSPWeakCredential — any other
#      selected method is unselected;
#   5. provisions one capset token for the CLI (token is never written into
#      this repository; see "Credentials" below);
#   6. verifies the capset catalog and prints the runtime summary.
#
# Restart recovery: the daemon reconciles long-running instances
# (--reconcile-interval, default 5m) and restarts them after crashes. Pass
# --restart-instance to force an immediate instance restart after deploy.
#
# Credentials: the instance secret and the capset token are sensitive.
#   - instance config/secret: --config/--secret or deploy/octobus/config.json
#     and deploy/octobus/secret.json (gitignored; copy the .example.json
#     files and fill in real values OUTSIDE of any commit);
#   - capset token: --token-file <path> or OCTOBUS_REPROBE_TOKEN; the script
#     copies it into a temporary file under ${TMPDIR:-/tmp} and deletes it.
#
# Pre-flight (runs before ANY mutation):
#   1. protoc — the daemon compiles the package proto with the external
#      `protoc` executable at import time (verified empirically: the import
#      step "Compiling service descriptor" fails with
#      `exec: "protoc": executable file not found in $PATH`). Without protoc
#      the script exits with code 3 and touches nothing. Unblock: install
#      protoc (or restore network to fetch it).
#   2. the octobus daemon binary;
#   3. the admin token (OCTOBUS_ADMIN_TOKEN — also used to bootstrap a fresh
#      daemon via OCTOBUS_BOOTSTRAP_ADMIN_TOKEN);
#   4. a capset token (--token-file or OCTOBUS_REPROBE_TOKEN);
#   5. instance config/secret files.
#
# Exit codes: 0 ok · 2 usage · 3 pre-flight blocked · 4 deploy step failed
# ---------------------------------------------------------------------------
set -euo pipefail

readonly EXIT_OK=0
readonly EXIT_USAGE=2
readonly EXIT_PREFLIGHT=3
readonly EXIT_DEPLOY=4

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEPLOY_DIR="$REPO_ROOT/deploy/octobus"
OCTOBUS_BIN="${OCTOBUS_BIN:-$REPO_ROOT/node_modules/@chaitin-ai/octobus-darwin-arm64/bin/octobus}"
ADMIN_ADDR="${OCTOBUS_ADDR:-127.0.0.1:9000}"

CAPSET_ID="reprobe"
SERVICE_ID="rtsp-evidence"
INSTANCE_ID="rtsp-evidence"
TOKEN_ID="cli"
METHOD_FULL="reprobe.v1.RTSPEvidenceService/RetestRTSPWeakCredential"

# Audit evidence (access.log, instance state) must survive reboots: macOS
# clears ${TMPDIR} on restart, so the data dir default lives under $HOME.
# Override with OCTOBUS_DATA_DIR. The stage dir also lives under the data
# dir: sandboxed callers (CI, agent shells) are denied ${TMPDIR}/TemporaryItems
# on macOS, which breaks daemon-side package reads during import. The stage is
# rebuilt from repo sources on every run and needs no persistence.
DATA_DIR="${OCTOBUS_DATA_DIR:-$HOME/.reprobe/octobus-data}"
STAGE_ROOT="${OCTOBUS_STAGE_DIR:-$DATA_DIR/stage}"
STAGE_PKG="$STAGE_ROOT/$SERVICE_ID"

CONFIG_FILE="$DEPLOY_DIR/config.json"
SECRET_FILE="$DEPLOY_DIR/secret.json"
TOKEN_FILE_ARG=""
RESTART_INSTANCE=0

die() { printf 'deploy.sh: %s\n' "$*" >&2; exit "$1"; }

usage() {
  sed -n '2,60p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "$EXIT_USAGE"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --config) [ "$#" -ge 2 ] || die "$EXIT_USAGE" "--config needs a path"; CONFIG_FILE="$2"; shift 2 ;;
    --secret) [ "$#" -ge 2 ] || die "$EXIT_USAGE" "--secret needs a path"; SECRET_FILE="$2"; shift 2 ;;
    --token-file) [ "$#" -ge 2 ] || die "$EXIT_USAGE" "--token-file needs a path"; TOKEN_FILE_ARG="$2"; shift 2 ;;
    --restart-instance) RESTART_INSTANCE=1; shift ;;
    -h|--help) usage ;;
    *) die "$EXIT_USAGE" "unknown argument: $1 (try --help)" ;;
  esac
done

octo() { "$OCTOBUS_BIN" --addr "$ADMIN_ADDR" "$@"; }

octo_exists() { octo "$@" >/dev/null 2>&1; }

# exact_field: exit 0 when $1 appears as a whole whitespace-delimited field
# on stdin. A plain `grep -q "$id"` is a substring test — a token named
# "client-1" would satisfy TOKEN_ID "cli" and an instance named
# "rtsp-evidence-2" would satisfy INSTANCE_ID "rtsp-evidence". Anchoring both
# sides to field boundaries makes the check an exact ID match without
# depending on the column order of the table output.
exact_field() {
  local needle escaped
  needle="$1"
  escaped="$(printf '%s' "$needle" | sed 's/[].[\*^$()+?{|]/\\&/g')"
  grep -qE "(^|[[:space:]])${escaped}([[:space:]]|$)"
}

# ---------------------------------------------------------------------------
# Pre-flight (read-only; runs before any mutation)
# ---------------------------------------------------------------------------

if ! command -v protoc >/dev/null 2>&1; then
  die "$EXIT_PREFLIGHT" \
    "blocked: daemon import requires protoc, which is not installed. \
The daemon compiles the package proto with the external protoc executable \
at import time; there is no prebuilt-descriptor substitute (service.json \
accepts only proto.roots/files, and OCTOBUS_DESCRIPTOR_PATH is runtime-only). \
Unblock: install protoc (or restore network to fetch it), then re-run this \
script. Nothing was changed."
fi

[ -x "$OCTOBUS_BIN" ] || die "$EXIT_PREFLIGHT" "octobus binary not found at $OCTOBUS_BIN (set OCTOBUS_BIN)"

if [ -z "${OCTOBUS_ADMIN_TOKEN:-}" ]; then
  die "$EXIT_PREFLIGHT" "OCTOBUS_ADMIN_TOKEN is not set. Export the daemon admin token; a fresh daemon is bootstrapped with it via OCTOBUS_BOOTSTRAP_ADMIN_TOKEN."
fi

if [ -n "$TOKEN_FILE_ARG" ]; then
  [ -r "$TOKEN_FILE_ARG" ] || die "$EXIT_PREFLIGHT" "token file not readable: $TOKEN_FILE_ARG"
  CAPSET_TOKEN="$(cat "$TOKEN_FILE_ARG")"
elif [ -n "${OCTOBUS_REPROBE_TOKEN:-}" ]; then
  CAPSET_TOKEN="$OCTOBUS_REPROBE_TOKEN"
else
  die "$EXIT_PREFLIGHT" "no capset token provided (use --token-file <path> or OCTOBUS_REPROBE_TOKEN). The token is never stored in the repository."
fi
[ -n "$CAPSET_TOKEN" ] || die "$EXIT_PREFLIGHT" "capset token is empty"

[ -r "$CONFIG_FILE" ] || die "$EXIT_PREFLIGHT" "instance config missing at $CONFIG_FILE (copy config.example.json and fill in real values; never commit credentials)"
[ -r "$SECRET_FILE" ] || die "$EXIT_PREFLIGHT" "instance secret missing at $SECRET_FILE (copy secret.example.json and fill in real values; never commit credentials)"

# ---------------------------------------------------------------------------
# Daemon (ensure running; bootstrap admin token on first start)
# ---------------------------------------------------------------------------

if ! octo status >/dev/null 2>&1; then
  mkdir -p "$DATA_DIR"
  echo "deploy.sh: starting octobus daemon (data dir $DATA_DIR, addr $ADMIN_ADDR)"
  OCTOBUS_BOOTSTRAP_ADMIN_TOKEN="$OCTOBUS_ADMIN_TOKEN" \
    nohup "$OCTOBUS_BIN" --addr "$ADMIN_ADDR" serve --data-dir "$DATA_DIR" \
    >>"$DATA_DIR/daemon.log" 2>&1 &
  for _ in $(seq 1 60); do
    octo status >/dev/null 2>&1 && break
    sleep 0.5
  done
  octo status >/dev/null 2>&1 || die "$EXIT_PREFLIGHT" "daemon did not become ready at $ADMIN_ADDR (see $DATA_DIR/daemon.log)"
fi

export OCTOBUS_ADMIN_TOKEN

# ---------------------------------------------------------------------------
# Stage the service package (offline, tsc-compiled)
# ---------------------------------------------------------------------------

echo "deploy.sh: staging service package at $STAGE_PKG"
rm -rf "$STAGE_PKG"
mkdir -p "$STAGE_PKG/bin" "$STAGE_PKG/node_modules/@chaitin-ai" "$STAGE_PKG/node_modules/@bufbuild" "$STAGE_PKG/node_modules/@grpc" "$STAGE_PKG/node_modules/@js-sdsl"

cp "$DEPLOY_DIR/package.json" "$STAGE_PKG/package.json"
cp "$DEPLOY_DIR/service.json" "$STAGE_PKG/service.json"
cp "$DEPLOY_DIR/config.schema.json" "$STAGE_PKG/config.schema.json"
cp "$DEPLOY_DIR/secret.schema.json" "$STAGE_PKG/secret.schema.json"
cp "$DEPLOY_DIR/bin/rtsp-evidence.js" "$STAGE_PKG/bin/rtsp-evidence.js"
if [[ "${REPROBE_E2E_GATE:-0}" == 1 ]]; then
  cp "$REPO_ROOT/tests/e2e/gate-probe.mjs" "$STAGE_PKG/bin/probe.js"
  cp "$REPO_ROOT/tests/e2e/gate-barrier.mjs" "$STAGE_PKG/bin/gate-barrier.mjs"
else
  cp "$DEPLOY_DIR/bin/probe.js" "$STAGE_PKG/bin/probe.js"
fi
chmod +x "$STAGE_PKG/bin/rtsp-evidence.js"
mkdir -p "$STAGE_PKG/proto/reprobe/v1"
cp "$REPO_ROOT/proto/reprobe/v1/reprobe.proto" "$STAGE_PKG/proto/reprobe/v1/reprobe.proto"

# Compile the two repo trees into the mirrored stage layout so the existing
# relative imports keep resolving (src service imports ../../../gen/ts/...).
"$REPO_ROOT/node_modules/.bin/tsc" \
  --module NodeNext --moduleResolution NodeNext --target ES2023 --lib ES2023 \
  --types node --strict --skipLibCheck --declaration false --sourceMap false \
  --rootDir "$REPO_ROOT" --outDir "$STAGE_PKG" \
  "$REPO_ROOT/gen/ts/reprobe/v1/reprobe_pb.ts" \
  $(find "$REPO_ROOT/octobus/rtsp-evidence/src" -name '*.ts') \
  || die "$EXIT_DEPLOY" "staging compile failed"

# Vendor the runtime dependency closure from the repo root node_modules
# (offline: the stage never runs npm). The manifest is static: a missing
# dependency means the assembled package cannot start, so this is fatal
# rather than a warning — every listed package must vendor or the deploy
# stops before any daemon-side mutation.
for dep in \
  "@chaitin-ai/octobus-sdk" \
  "@bufbuild/protobuf" \
  "@grpc/grpc-js" \
  "@grpc/proto-loader" \
  "@protobufjs" \
  "@js-sdsl/ordered-map" \
  "commander" "undici" "undici-types" "yaml" "long"; do
  src="$REPO_ROOT/node_modules/$dep"
  [ -e "$src" ] || die "$EXIT_DEPLOY" \
    "staging failed: dependency $dep missing in repo node_modules (the offline stage cannot install it)"
  mkdir -p "$STAGE_PKG/node_modules/$(dirname "$dep")"
  cp -R "$src" "$STAGE_PKG/node_modules/$dep"
done

# ---------------------------------------------------------------------------
# Import (idempotent: import == import-or-update)
# ---------------------------------------------------------------------------

echo "deploy.sh: importing service $SERVICE_ID"
octo service import "$SERVICE_ID" "$STAGE_PKG" --build never --offline \
  || die "$EXIT_DEPLOY" "service import failed"

# ---------------------------------------------------------------------------
# Instance: exactly one long-running instance (design §5.2 single process)
# ---------------------------------------------------------------------------

if octo_exists instance get "$INSTANCE_ID"; then
  echo "deploy.sh: instance $INSTANCE_ID already exists; verifying runtime mode"
  # The single long-running instance is the concurrency gate invariant
  # (design §5.2): a drifted instance (on-demand, scale-to-zero or a
  # recreated replica) must fail the deploy, never be silently reused.
  # instance get renders JSON: match the quoted RuntimeMode value.
  if ! octo instance get "$INSTANCE_ID" | grep -qF '"long-running"'; then
    die "$EXIT_DEPLOY" "instance $INSTANCE_ID exists but is not long-running; refusing to continue on a drifted instance (design §5.2). Inspect and remove it manually."
  fi
  echo "deploy.sh: instance $INSTANCE_ID already exists; updating config and secret"
  octo instance update-config "$INSTANCE_ID" --config "$CONFIG_FILE" \
    || die "$EXIT_DEPLOY" "instance update-config failed"
  octo instance update-secret "$INSTANCE_ID" --secret "$SECRET_FILE" \
    || die "$EXIT_DEPLOY" "instance update-secret failed"
  if [ "$RESTART_INSTANCE" -eq 1 ]; then
    octo instance restart "$INSTANCE_ID" || die "$EXIT_DEPLOY" "instance restart failed"
  fi
else
  echo "deploy.sh: creating single long-running instance $INSTANCE_ID"
  octo instance create "$INSTANCE_ID" \
    --service "$SERVICE_ID" \
    --runtime-mode long-running \
    --config "$CONFIG_FILE" \
    --secret "$SECRET_FILE" \
    || die "$EXIT_DEPLOY" "instance create failed"
fi

# ---------------------------------------------------------------------------
# Capset: exactly one method selected (minimal exposure)
# ---------------------------------------------------------------------------

if ! octo_exists capset get "$CAPSET_ID"; then
  echo "deploy.sh: creating capset $CAPSET_ID"
  octo capset create "$CAPSET_ID" --name "reprobe capability set" \
    || die "$EXIT_DEPLOY" "capset create failed"
fi

# list-instances renders JSON: match the quoted InstanceID value so a
# redeploy recognizes the existing membership instead of re-adding and
# tripping the daemon's UNIQUE constraint.
if ! octo capset list-instances "$CAPSET_ID" 2>/dev/null | grep -qF "\"InstanceID\": \"$INSTANCE_ID\""; then
  echo "deploy.sh: adding instance $INSTANCE_ID to capset $CAPSET_ID (no all-methods)"
  octo capset add-instance "$CAPSET_ID" "$INSTANCE_ID" --no-all-methods \
    || die "$EXIT_DEPLOY" "capset add-instance failed"
fi

# Select the exact method and unselect everything else: the capset must never
# drift to a broader exposure across redeploys.
echo "deploy.sh: enforcing minimal capset exposure (exactly $METHOD_FULL)"
# The daemon lists methods as JSON ("methods": [...] or null), one CAPSET
# argument; select/unselect take CAPSET INSTANCE METHOD (verified against
# the pinned daemon binary).
METHODS_JSON="$(octo capset list-methods "$CAPSET_ID")"
if ! printf '%s' "$METHODS_JSON" | grep -qF "$METHOD_FULL"; then
  octo capset select-method "$CAPSET_ID" "$INSTANCE_ID" "$METHOD_FULL" \
    || die "$EXIT_DEPLOY" "capset select-method failed"
  METHODS_JSON="$(octo capset list-methods "$CAPSET_ID")"
fi
OTHER_METHODS="$(printf '%s' "$METHODS_JSON" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("\n".join(m for m in (d.get("methods") or []) if m != sys.argv[1]))' "$METHOD_FULL" 2>/dev/null || true)"
for other in $OTHER_METHODS; do
  echo "deploy.sh: unselecting unexpected method $other"
  if ! octo capset unselect-method "$CAPSET_ID" "$INSTANCE_ID" "$other"; then
    # Idempotent tolerance: the unselect is only fatal when the method is
    # still selected afterwards. A stale token or an already-unselected
    # method must not fail a re-deploy.
    if octo capset list-methods "$CAPSET_ID" | grep -qF "$other"; then
      die "$EXIT_DEPLOY" "capset unselect-method $other failed and the method is still selected"
    fi
    echo "deploy.sh: unselect-method $other failed but the method is no longer selected (idempotent no-op)"
  fi
done

# ---------------------------------------------------------------------------
# Capset token (never committed; temp file outside the repository)
# ---------------------------------------------------------------------------

# list-tokens masks token values and the daemon has no get-token, so
# existence is probed by provisioning: the UNIQUE(capset_id, id) constraint
# means the token id already exists, which is exactly the idempotent case.
echo "deploy.sh: provisioning capset token $TOKEN_ID (idempotent)"
TOKEN_TMP="$(mktemp "${TMPDIR:-/tmp}/reprobe-capset-token.XXXXXX")"
trap 'rm -f "$TOKEN_TMP"' EXIT
printf '%s' "$CAPSET_TOKEN" > "$TOKEN_TMP"
chmod 600 "$TOKEN_TMP"
if octo capset add-token "$CAPSET_ID" "$TOKEN_ID" \
  --name "reprobe CLI token" --token-file "$TOKEN_TMP" 2>"$TOKEN_TMP.err"; then
  echo "deploy.sh: provisioned capset token $TOKEN_ID"
elif grep -q "UNIQUE constraint" "$TOKEN_TMP.err"; then
  echo "deploy.sh: capset token $TOKEN_ID already provisioned (rotate by adding a new token id)"
else
  die "$EXIT_DEPLOY" "capset add-token failed: $(tail -1 "$TOKEN_TMP.err")"
fi
rm -f "$TOKEN_TMP" "$TOKEN_TMP.err"
trap - EXIT

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

echo "deploy.sh: verifying catalog"
CATALOG_OUT="$(octo catalog "$CAPSET_ID" --connect || true)"
printf '%s' "$CATALOG_OUT" | grep -qF "$METHOD_FULL" \
  || die "$EXIT_DEPLOY" "verification failed: catalog does not expose $METHOD_FULL"

echo "deploy.sh: OK — service=$SERVICE_ID instance=$INSTANCE_ID capset=$CAPSET_ID method=$METHOD_FULL"
echo "deploy.sh: daemon data dir: $DATA_DIR (access.log lives here; read via 'octobus logs')"
echo "deploy.sh: restart recovery: daemon reconcile restarts the long-running instance automatically (default 5m; see 'octobus serve --help')"
echo "deploy.sh: container recovery: requires daemon-as-main-process + --restart=always (bootstrap form does NOT survive host reboot; see docs/deploy-fresh-machine.md §5e)"
