#!/usr/bin/env bash
#
# Packet-level assertion script for the RTSP repro lab E2E (tasks.md T11).
#
# The lab bridge is `internal: true` (spec 10: no host exposure, no egress),
# so neither this script nor any host process can sniff or reach the lab
# targets directly, and no tcpdump/socket option can see the probe traffic
# without touching the compose isolation. The task prescribes the substitute
# explicitly: when packet capture is unavailable, use observable equivalents
# (front-proxy access logs / counters). This script therefore asserts the
# network-level invariants through counters recorded by the driver's fixture
# RTSP servers (lab_driver.ts), which observe real TCP connections and real
# bytes over the real lab bridge:
#
#   - zero Basic bytes:      the Basic-challenge fixture counts every
#                            Authorization header it ever receives; the probe
#                            must send none (SAF-003) and no header may start
#                            with "Basic " on any fixture;
#   - at most one negative attempt: the synthetic digest fixture tags each
#                            authorized request as 'historical' (the known
#                            credential) or 'other'; exactly one 'other'
#                            attempt may occur, and it is the final attempt;
#   - pinned IP / one resolution: the driver counts resolveDns invocations
#                            (the policy resolves exactly once per request)
#                            and records the dialed connect address of every
#                            attempt; every dial must be the pinned IP
#                            literal, never the hostname;
#   - fresh connection per attempt: per-connection request counts of the
#                            digest fixtures (1 request = anonymous attempt,
#                            2 requests = challenge + authorized resend);
#   - zero requests after policy/capacity refusal: the counter fixture is
#                            the refused concurrent request's target and must
#                            observe zero connections.
#
# Statistics discipline (task T11): p95 is reported only with >= 100 samples
# per scenario; with fewer samples only the median and maximum are reported.
# One driver run yields one sample per scenario, so this script reports
# median/max and keeps the p95 path gated behind the sample-count check.
#
# Environment (must already be running):
#   deploy/lab/rebuild-mediamtx.sh   # offline pinned image build (idempotent)
#   docker compose -f deploy/lab/compose.yaml up -d --wait
#
# Teardown:
#   docker compose -f deploy/lab/compose.yaml down
#
# Exit code is 0 only when every assertion passes.
#
set -uo pipefail

# The docker daemon's proxy is dead: never forward proxy variables to docker.
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
NETWORK="reprobe-lab_lab"
RUNNER="arm64v8/ubuntu:22.04"
DRIVER_TS="$REPO_ROOT/tests/e2e/lab_driver.ts"
DIST_DIR="$REPO_ROOT/tests/e2e/.lab-dist"
DRIVER_JS="$DIST_DIR/tests/e2e/lab_driver.js"
DRIVER_REMOTE="/repo/tests/e2e/.lab-dist/tests/e2e/lab_driver.js"

# 1. The lab stack must be up.
if ! docker network ls --format '{{.Name}}' | grep -qx "$NETWORK"; then
  echo "error: lab network $NETWORK not found" >&2
  echo "       start the lab: docker compose -f deploy/lab/compose.yaml up -d --wait" >&2
  exit 1
fi
for svc in rtsp-weak rtsp-fixed rtsp-noauth rtsp-blackhole mtx-backend; do
  state="$(docker inspect --format '{{.State.Status}}' "reprobe-lab-${svc}-1" 2>/dev/null || true)"
  if [[ "$state" != "running" ]]; then
    echo "error: container reprobe-lab-${svc}-1 is not running (state=${state:-missing})" >&2
    echo "       start the lab: docker compose -f deploy/lab/compose.yaml up -d --wait" >&2
    exit 1
  fi
done

# 2. Linux-arm64 node runtime (mounted into the runner container). The
#    download goes through the host proxy, which is alive (the docker
#    daemon's own proxy is dead, hence the runtime is fetched on the host).
NODE_BIN="${REPROBE_LAB_NODE_BIN:-$HOME/sdk/node24-linux-arm64/bin/node}"
if [[ ! -x "$NODE_BIN" ]]; then
  echo "error: linux-arm64 node runtime not found at $NODE_BIN" >&2
  cat >&2 <<'UNBLOCK'
unblock (host-side download, one time):
  export http_proxy=http://127.0.0.1:7897 https_proxy=http://127.0.0.1:7897
  mkdir -p ~/sdk && cd ~/sdk
  curl -sSL -o node.tar.xz https://nodejs.org/dist/v24.14.0/node-v24.14.0-linux-arm64.tar.xz
  tar -xf node.tar.xz && mv node-v24.14.0-linux-arm64 node24-linux-arm64 && rm -f node.tar.xz
  # or point REPROBE_LAB_NODE_BIN at any node >= 20 linux-arm64 binary
UNBLOCK
  exit 1
fi
NODE_MOUNT="$(dirname "$(dirname "$NODE_BIN")")"

# 3. Compile the driver (host node + repo-pinned typescript) when stale.
command -v node >/dev/null 2>&1 || {
  echo "error: host node not on PATH (needed to compile the driver with the repo tsc)" >&2
  exit 1
}
if [[ ! -f "$DRIVER_JS" || "$DRIVER_TS" -nt "$DRIVER_JS" ]] \
  || find "$REPO_ROOT/octobus/rtsp-evidence/src" "$REPO_ROOT/gen/ts" -name '*.ts' -newer "$DRIVER_JS" -print -quit 2>/dev/null | grep -q .; then
  mkdir -p "$DIST_DIR"
  if ! (cd "$REPO_ROOT" && node node_modules/typescript/bin/tsc \
      --outDir tests/e2e/.lab-dist \
      --module nodenext --moduleResolution nodenext \
      --target es2023 --lib es2023 --types node --strict --skipLibCheck \
      tests/e2e/lab_driver.ts); then
    echo "error: driver tsc build failed" >&2
    exit 1
  fi
fi

# 4. Run the driver inside the lab network (fixture aliases make the
#    in-process fixture servers reachable through the bridge DNS).
REPORT="$(mktemp)"
trap 'rm -f "$REPORT"' EXIT
if ! docker run --rm --network "$NETWORK" \
    --network-alias rtsp-fixture-basic --network-alias rtsp-fixture-malchallenge \
    --network-alias rtsp-fixture-malsdp --network-alias rtsp-fixture-synthetic \
    --network-alias rtsp-fixture-counter \
    -v "$REPO_ROOT:/repo:ro" -v "$NODE_MOUNT:/opt/node24:ro" \
    --entrypoint /opt/node24/bin/node \
    "$RUNNER" "$DRIVER_REMOTE" >"$REPORT" 2>/dev/null; then
  echo "error: driver run failed" >&2
  exit 1
fi

# 5. Assertions (JSON parsing via the host node; no jq dependency).
REPORT_FILE="$REPORT" node <<'NODE_JS'
const fs = require('node:fs');
const report = JSON.parse(fs.readFileSync(process.env.REPORT_FILE, 'utf8'));

let pass = 0;
let failN = 0;
function check(name, ok, detail) {
  if (ok) {
    pass += 1;
    console.log(`PASS ${name}${detail ? ` (${detail})` : ''}`);
  } else {
    failN += 1;
    console.log(`FAIL ${name}${detail ? `: ${detail}` : ''}`);
  }
}
const byId = (id) => report.scenarios.find((s) => s.id === id);
const fixtures = report.fixtures || {};

// --- zero Basic bytes: no fixture may ever observe a Basic Authorization
// --- header, and the Basic-challenge fixture must see zero Authorization
// --- headers at all (the probe sends none against an unsupported scheme).
for (const name of Object.keys(fixtures)) {
  const fx = fixtures[name];
  check(
    `fixture ${name}: zero Basic bytes on the wire`,
    fx.basicHeaderSeen === false,
    JSON.stringify(fx),
  );
}
check(
  'Basic-only challenge: zero Authorization headers sent',
  fixtures.basic && fixtures.basic.authHeadersSeen === 0,
  fixtures.basic && `authHeadersSeen=${fixtures.basic.authHeadersSeen}`,
);
check(
  'malformed challenge: zero Authorization headers sent',
  fixtures.malchallenge && fixtures.malchallenge.authHeadersSeen === 0,
  fixtures.malchallenge && `authHeadersSeen=${fixtures.malchallenge.authHeadersSeen}`,
);

// --- fresh connection per attempt + at most one negative attempt: the
// --- synthetic digest fixture observes the full three-attempt chain.
// --- One request on a connection = anonymous attempt; two requests =
// --- challenge followed by one authorized resend (historical or negative).
{
  const fx = fixtures.synthetic || {};
  check(
    'synthetic: fresh connection per attempt (3 attempts -> 3 connections)',
    fx.connections === 3 && JSON.stringify(fx.requestsPerConnection) === JSON.stringify([1, 2, 2]),
    JSON.stringify({ connections: fx.connections, requestsPerConnection: fx.requestsPerConnection }),
  );
  const kinds = fx.authKinds || [];
  const negativeCount = kinds.filter((kind) => kind === 'other').length;
  check(
    'synthetic: negative control runs at most once and is the final attempt',
    negativeCount === 1 && kinds[kinds.length - 1] === 'other',
    JSON.stringify(kinds),
  );
}

// --- zero requests after capacity refusal: the refused concurrent request
// --- targets the counter fixture and must never reach it.
check(
  'concurrency refusal: zero requests reach the refused target',
  fixtures.counter && fixtures.counter.connections === 0,
  fixtures.counter && `connections=${fixtures.counter.connections}`,
);

// --- pinned IP: one DNS resolution per request, every attempt dials the
// --- pinned IP literal (never the hostname).
const probeScenarios = (report.scenarios || []).filter((s) => s.evidence);
for (const s of probeScenarios) {
  check(
    `scenario ${s.id}: single DNS resolution (resolveCount=1)`,
    s.observations && s.observations.resolveCount === 1,
    s.observations && `resolveCount=${s.observations.resolveCount}`,
  );
  check(
    `scenario ${s.id}: every attempt dialed the pinned IP literal`,
    s.observations && s.observations.probeConnectHostsAreIp === true && s.observations.probeConnectAllPinned === true,
    s.observations && JSON.stringify({
      connect: s.observations.probeConnectCount,
      hostsAreIp: s.observations.probeConnectHostsAreIp,
      allPinned: s.observations.probeConnectAllPinned,
    }),
  );
}
const denied = byId('dns-denied');
if (denied) {
  check(
    'dns-denied: one resolution, zero dials, zero connections (ADDRESS_DENIED)',
    denied.serviceError === 'PERMISSION_DENIED' &&
      denied.failureReasonCode === 'ADDRESS_DENIED' &&
      denied.observations.resolveCount === 1 &&
      denied.observations.policyDialCount === 0 &&
      denied.observations.probeConnectCount === 0,
    JSON.stringify({ serviceError: denied.serviceError, reason: denied.failureReasonCode, obs: denied.observations }),
  );
}

// --- Statistics discipline: p95 requires >= 100 samples per scenario; with
// --- one driver run (one sample per scenario) only median and maximum are
// --- reported. The p95 computation is kept behind the sample-count gate.
function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}
function p95(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1);
  return sorted[idx];
}
const byScenario = new Map();
for (const s of report.scenarios || []) {
  if (!byScenario.has(s.id)) byScenario.set(s.id, []);
  byScenario.get(s.id).push(s.elapsedMs);
}
console.log('== latency stats (samples per scenario, ms)');
for (const [id, samples] of [...byScenario.entries()].sort()) {
  const n = samples.length;
  const stats = n >= 100
    ? `median=${median(samples)} max=${Math.max(...samples)} p95=${p95(samples)}`
    : `median=${median(samples)} max=${Math.max(...samples)} (p95 withheld: ${n} < 100 samples)`;
  console.log(`   ${id}: n=${n} ${stats}`);
}

console.log(`summary: pass=${pass} fail=${failN}`);
process.exit(failN === 0 ? 0 : 1);
NODE_JS
