// ---------------------------------------------------------------------------
// Lab E2E driver: runs the REAL octobus/rtsp-evidence service layer
// (policy -> probe -> RTSP client) against the deploy/lab docker lab.
//
// The lab bridge is `internal: true` (spec 10: no host exposure), so this
// driver is executed by tests/e2e/lab_test.go and tests/e2e/packet_assertions.sh
// inside a throwaway container attached to the reprobe-lab_lab network:
//
//   docker run --rm --network reprobe-lab_lab \
//     --network-alias rtsp-fixture-basic --network-alias rtsp-fixture-malchallenge \
//     --network-alias rtsp-fixture-malsdp --network-alias rtsp-fixture-synthetic \
//     --network-alias rtsp-fixture-counter \
//     -v <repo>:/repo:ro -v <linux-node>:/opt/node24:ro \
//     --entrypoint /opt/node24/bin/node arm64v8/ubuntu:22.04 \
//     /repo/tests/e2e/.lab-dist/tests/e2e/lab_driver.js
//
// Lab targets (deploy/lab/compose.yaml, T11-A):
//   rtsp-weak    digest front, historical creds still valid  -> confirmed
//   rtsp-fixed   digest front, historical creds rotated       -> fixed
//   rtsp-noauth  anonymous MediaMTX                           -> unauthorized
//   rtsp-blackhole accepts TCP, never answers                 -> inconclusive
//   mtx-backend  lab infrastructure (private DNS, not in special_hosts)
//
// Five scenario shapes have no lab service (Basic-only challenge, malformed
// challenge, malformed SDP, the RTSP-AUTH-006 synthetic boundary and the
// concurrency zero-request counter). They are served by the in-process
// fixture RTSP servers below, reached through the docker network aliases:
// the client dials a real 172.x address over the real lab bridge, so every
// fixture observation below counts real TCP connections and real bytes.
// This is the observable substitute for packet capture that the task
// prescribes (proxy access logs / counters) — see packet_assertions.sh.
//
// The driver asserts nothing: it prints one JSON report on stdout and the
// assertions live in lab_test.go (scenario matrix) and packet_assertions.sh
// (packet-level invariants). The report deliberately contains no credential
// values, no Authorization material and no raw target addresses; lab_test.go
// additionally asserts that on the whole stdout+stderr.
// ---------------------------------------------------------------------------

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import net, { isIP, type Socket } from 'node:net';
import { performance } from 'node:perf_hooks';

import { create } from '@bufbuild/protobuf';
import { timestampNow, type Timestamp } from '@bufbuild/protobuf/wkt';

import {
  AttemptKind,
  AttemptOutcome,
  AuthScheme,
  ErrorClass,
  RetestRTSPWeakCredentialRequestSchema,
  type EvidenceBundle,
} from '../../gen/ts/reprobe/v1/reprobe_pb.js';
import { createProbeGate, type ProbeGate } from '../../octobus/rtsp-evidence/src/concurrency.js';
import { DEFAULT_BUDGETS, type ServiceConfig } from '../../octobus/rtsp-evidence/src/config.js';
import type { CredentialRecord, TargetTuple } from '../../octobus/rtsp-evidence/src/policy.js';
import { runProbe, type ProbeInput, type ProbeResult } from '../../octobus/rtsp-evidence/src/probe.js';
import type { SocketLike } from '../../octobus/rtsp-evidence/src/rtsp/client.js';
import {
  createRtspEvidenceService,
  ServiceError,
  type FailureArtifact,
  type RtspEvidenceService,
} from '../../octobus/rtsp-evidence/src/service.js';

// ---------------------------------------------------------------------------
// Lab configuration (fake test-only credentials, spec 8.2)
// ---------------------------------------------------------------------------

const SCOPE_ID = 'docker-lab';
const WEAK_USER = 'admin';
const WEAK_PASSWORD = 'admin123'; // historical weak credential (rtsp-weak)
const FINGERPRINT_KEY = 'lab-e2e-fingerprint-hmac-key';
const FINGERPRINT_KEY_ID = 'lab-e2e';
const FIXED_ATTEMPT_TIMEOUT_MS = 3000; // service v1 fixed budget (validated)
const FIXED_TOTAL_TIMEOUT_MS = 20000;

interface TargetSpec {
  readonly host: string;
  readonly port: number;
  readonly path: string;
}

function target(host: string, port: number, path = '/stream'): TargetTuple {
  return Object.freeze({ host, port, path });
}

// Allowlist: every scenario target. mtx-backend is listed so the DNS-denied
// scenario reaches the resolve+pin step (denial must come from address class,
// not from the allowlist). rtsp-weak:8555 has no listener (connection refused).
const ALLOWLIST: readonly TargetTuple[] = [
  target('rtsp-weak', 8554),
  target('rtsp-fixed', 8554),
  target('rtsp-noauth', 8554),
  target('rtsp-blackhole', 8554),
  target('rtsp-weak', 8555), // connection-refused scenario
  target('mtx-backend', 8554), // DNS-denied scenario (not a special host)
  target('rtsp-fixture-basic', 18554),
  target('rtsp-fixture-malchallenge', 18555),
  target('rtsp-fixture-malsdp', 18556),
  target('rtsp-fixture-synthetic', 18557),
  target('rtsp-fixture-counter', 18558),
];

// SAF-001 docker-lab exceptions: private-address service names only. mtx-backend
// is deliberately absent so its private DNS answer is denied (rebinding
// defense scenario).
const SPECIAL_HOSTS: ReadonlySet<string> = new Set([
  'rtsp-weak',
  'rtsp-fixed',
  'rtsp-noauth',
  'rtsp-blackhole',
  'rtsp-fixture-basic',
  'rtsp-fixture-malchallenge',
  'rtsp-fixture-malsdp',
  'rtsp-fixture-synthetic',
  'rtsp-fixture-counter',
]);

function credential(ref: string, bound: TargetTuple): [string, CredentialRecord] {
  return [
    ref,
    Object.freeze({
      username: WEAK_USER,
      password: WEAK_PASSWORD,
      scopeId: SCOPE_ID,
      target: bound,
    }),
  ];
}

const CREDENTIALS: ReadonlyMap<string, CredentialRecord> = new Map([
  credential('camera-admin-001', target('rtsp-weak', 8554)),
  credential('camera-fixed-001', target('rtsp-fixed', 8554)),
  credential('camera-noauth-001', target('rtsp-noauth', 8554)),
  credential('camera-blackhole-001', target('rtsp-blackhole', 8554)),
  credential('camera-refused-001', target('rtsp-weak', 8555)),
  credential('camera-denied-001', target('mtx-backend', 8554)),
  credential('camera-basic-001', target('rtsp-fixture-basic', 18554)),
  credential('camera-malchallenge-001', target('rtsp-fixture-malchallenge', 18555)),
  credential('camera-malsdp-001', target('rtsp-fixture-malsdp', 18556)),
  credential('camera-synthetic-001', target('rtsp-fixture-synthetic', 18557)),
  credential('camera-counter-001', target('rtsp-fixture-counter', 18558)),
]);

const CONFIG: ServiceConfig = Object.freeze({
  allowlist: ALLOWLIST,
  specialHosts: SPECIAL_HOSTS,
  budgets: DEFAULT_BUDGETS,
  credentials: CREDENTIALS,
  fingerprintHmacKey: FINGERPRINT_KEY,
  fingerprintHmacKeyId: FINGERPRINT_KEY_ID,
});

// ---------------------------------------------------------------------------
// In-process fixture RTSP servers (reached via docker network aliases)
// ---------------------------------------------------------------------------

type FixtureMode = 'basic' | 'malchallenge' | 'malsdp' | 'synthetic' | 'counter';

interface FixtureObservations {
  connections: number;
  describes: number;
  authHeadersSeen: number;
  basicHeaderSeen: boolean;
  requestsPerConnection: number[];
  authKinds: string[]; // synthetic only: 'historical' | 'other'
}

function freshObservations(): FixtureObservations {
  return {
    connections: 0,
    describes: 0,
    authHeadersSeen: 0,
    basicHeaderSeen: false,
    requestsPerConnection: [],
    authKinds: [],
  };
}

const SYNTHETIC_REALM = 'ipcam';
const SYNTHETIC_NONCE = 'lab-synthetic-nonce-v1';
const BASIC_REALM = 'camera';

// Minimal but structurally complete SDP (isValidSdp requires v=0 plus o=, s=,
// m= lines).
const VALID_SDP = 'v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=lab-fixture\r\nm=video 0 RTP/AVP 96\r\n';
const MALFORMED_SDP = 'this is not an sdp body at all';

function md5hex(value: string): string {
  return createHash('md5').update(value, 'utf8').digest('hex');
}

function digestExpectedResponse(username: string, password: string, uri: string): string {
  const ha1 = md5hex(`${username}:${SYNTHETIC_REALM}:${password}`);
  const ha2 = md5hex(`DESCRIBE:${uri}`);
  return md5hex(`${ha1}:${SYNTHETIC_NONCE}:${ha2}`);
}

// Digest auth-param parser (mirrors deploy/lab/rtsp-digest-front.py).
function parseAuthParams(value: string): Map<string, string> | null {
  if (!value.toLowerCase().startsWith('digest')) return null;
  const params = value.slice('digest'.length);
  const parts: string[] = [];
  let current = '';
  let quoted = false;
  let escaped = false;
  for (const ch of params) {
    if (escaped) {
      current += ch;
      escaped = false;
    } else if (ch === '\\' && quoted) {
      current += ch;
      escaped = true;
    } else if (ch === '"') {
      quoted = !quoted;
      current += ch;
    } else if (ch === ',' && !quoted) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  parts.push(current);
  const out = new Map<string, string>();
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed === '' || !trimmed.includes('=')) continue;
    const separator = trimmed.indexOf('=');
    const key = trimmed.slice(0, separator).trim().toLowerCase();
    let raw = trimmed.slice(separator + 1).trim();
    if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
      raw = raw.slice(1, -1).replaceAll('\\"', '"').replaceAll('\\\\', '\\');
    }
    out.set(key, raw);
  }
  return out;
}

function rtspResponse(status: string, cseq: string, extraHeaders: string, body: string): Buffer {
  return Buffer.from(
    `RTSP/1.0 ${status}\r\nCSeq: ${cseq}\r\n${extraHeaders}Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`,
    'latin1',
  );
}

function digestChallenge(cseq: string, realm: string, nonce: string): Buffer {
  return rtspResponse(
    '401 Unauthorized',
    cseq,
    `WWW-Authenticate: Digest realm="${realm}", nonce="${nonce}", algorithm="MD5"\r\n`,
    '',
  );
}

function basicChallenge(cseq: string): Buffer {
  return rtspResponse('401 Unauthorized', cseq, `WWW-Authenticate: Basic realm="${BASIC_REALM}"\r\n`, '');
}

// Digest challenge missing the mandatory nonce: parseDigestChallenge throws,
// decideAuth returns 'conflict' and the client classifies the attempt as
// malformed RTSP without ever sending credentials.
function malformedChallenge(cseq: string): Buffer {
  return rtspResponse('401 Unauthorized', cseq, `WWW-Authenticate: Digest realm="${SYNTHETIC_REALM}"\r\n`, '');
}

function sdpResponse(cseq: string, body: string): Buffer {
  return rtspResponse('200 OK', cseq, 'Content-Type: application/sdp\r\n', body);
}

// Reads one request header block; resolves null on close, silence or oversize.
function readHeaderBlock(
  socket: Socket,
  timeoutMs = 5000,
): Promise<{ requestLine: string; headers: Map<string, string> } | null> {
  return new Promise((resolve) => {
    let data = Buffer.alloc(0);
    const timer = setTimeout(() => done(null), timeoutMs);
    function done(value: { requestLine: string; headers: Map<string, string> } | null): void {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('end', onEnd);
      socket.off('error', onError);
      resolve(value);
    }
    const onData = (chunk: Buffer): void => {
      data = Buffer.concat([data, chunk]);
      const separator = data.indexOf('\r\n\r\n');
      if (separator >= 0) {
        const head = data.subarray(0, separator).toString('latin1');
        const lines = head.split('\r\n');
        const headers = new Map<string, string>();
        for (const line of lines.slice(1)) {
          const colon = line.indexOf(':');
          if (colon > 0) {
            headers.set(line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim());
          }
        }
        done({ requestLine: lines[0] ?? '', headers });
        return;
      }
      if (data.length > 64 * 1024) done(null);
    };
    const onEnd = (): void => done(null);
    const onError = (): void => done(null);
    socket.on('data', onData);
    socket.once('end', onEnd);
    socket.once('error', onError);
  });
}

async function handleFixtureConnection(
  mode: FixtureMode,
  socket: Socket,
  obs: FixtureObservations,
): Promise<void> {
  obs.connections += 1;
  let requests = 0;
  try {
    for (;;) {
      const block = await readHeaderBlock(socket);
      if (block === null) break;
      const { requestLine, headers } = block;
      if (!requestLine.toUpperCase().startsWith('DESCRIBE ')) break;
      requests += 1;
      obs.describes += 1;
      const cseq = headers.get('cseq') ?? '1';
      const auth = headers.get('authorization');

      switch (mode) {
        case 'basic': {
          if (auth !== undefined) {
            obs.authHeadersSeen += 1;
            if (/^basic /i.test(auth)) obs.basicHeaderSeen = true;
          }
          socket.write(basicChallenge(cseq));
          break;
        }
        case 'malchallenge': {
          if (auth !== undefined) {
            obs.authHeadersSeen += 1;
            if (/^basic /i.test(auth)) obs.basicHeaderSeen = true;
          }
          socket.write(malformedChallenge(cseq));
          break;
        }
        case 'malsdp': {
          if (auth !== undefined) {
            obs.authHeadersSeen += 1;
            if (/^basic /i.test(auth)) obs.basicHeaderSeen = true;
          }
          socket.write(sdpResponse(cseq, MALFORMED_SDP));
          break;
        }
        case 'synthetic': {
          let authKind: string | null = null;
          if (auth !== undefined) {
            obs.authHeadersSeen += 1;
            if (/^basic /i.test(auth)) obs.basicHeaderSeen = true;
            const params = parseAuthParams(auth);
            const username = params?.get('username') ?? '';
            const realm = params?.get('realm') ?? '';
            const nonce = params?.get('nonce') ?? '';
            const uri = params?.get('uri') ?? '';
            const response = params?.get('response') ?? '';
            const digestWellFormed =
              username !== '' && response !== '' && uri !== '';
            const shapeOk =
              digestWellFormed && username === WEAK_USER && realm === SYNTHETIC_REALM && nonce === SYNTHETIC_NONCE;
            // Derived synthetic boundary (RTSP-AUTH-006): accept any credential
            // that is not the historical one, reject the historical one. A
            // synthetic fixture can produce this combination without matching
            // a real device implementation (knowledge/rules.json RTSP-AUTH-006).
            authKind =
              shapeOk && response === digestExpectedResponse(WEAK_USER, WEAK_PASSWORD, uri)
                ? 'historical'
                : 'other';
            if (authKind === 'historical' || !shapeOk) {
              socket.write(digestChallenge(cseq, SYNTHETIC_REALM, SYNTHETIC_NONCE));
            } else {
              socket.write(sdpResponse(cseq, VALID_SDP));
            }
          } else {
            socket.write(digestChallenge(cseq, SYNTHETIC_REALM, SYNTHETIC_NONCE));
          }
          if (authKind !== null) obs.authKinds.push(authKind);
          break;
        }
        case 'counter': {
          if (auth !== undefined) {
            obs.authHeadersSeen += 1;
            if (/^basic /i.test(auth)) obs.basicHeaderSeen = true;
          }
          socket.write(digestChallenge(cseq, SYNTHETIC_REALM, SYNTHETIC_NONCE));
          break;
        }
      }
    }
  } catch {
    // A hostile client must never crash the fixture.
  } finally {
    obs.requestsPerConnection.push(requests);
    socket.destroy();
  }
}

const FIXTURES: readonly { mode: FixtureMode; port: number; name: string }[] = [
  { mode: 'basic', port: 18554, name: 'basic' },
  { mode: 'malchallenge', port: 18555, name: 'malchallenge' },
  { mode: 'malsdp', port: 18556, name: 'malsdp' },
  { mode: 'synthetic', port: 18557, name: 'synthetic' },
  { mode: 'counter', port: 18558, name: 'counter' },
];

async function startFixtures(): Promise<Record<string, FixtureObservations>> {
  const observations: Record<string, FixtureObservations> = {};
  await Promise.all(
    FIXTURES.map(
      (fixture) =>
        new Promise<void>((resolve) => {
          observations[fixture.name] = freshObservations();
          const server = net.createServer((socket) => {
            void handleFixtureConnection(fixture.mode, socket, observations[fixture.name]);
          });
          server.listen(fixture.port, '0.0.0.0', () => resolve());
        }),
    ),
  );
  return observations;
}

// ---------------------------------------------------------------------------
// Transport dials
// ---------------------------------------------------------------------------

// The policy boundary takes a SYNCHRONOUS resolver (service.ts contract),
// and node 24 removed dns.lookupSync. getent ahosts goes through the
// container's real getaddrinfo path (/etc/nsswitch.conf -> Docker embedded
// DNS at 127.0.0.11), so this is genuine system resolution — the same
// resolution the daemon-side wiring would perform — not a static host map.
// A failed or empty resolution surfaces as an empty answer list, which
// pinAddress turns into a deterministic ADDRESS_DENIED.
function resolveHostSync(host: string): string[] {
  let out: string;
  try {
    out = execFileSync('getent', ['ahosts', host], {
      encoding: 'utf8',
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return [];
  }
  const addresses = out
    .split('\n')
    .map((line) => (line.split(/[ \t]+/)[0] ?? '').trim())
    .filter((part) => part !== '');
  return [...new Set(addresses)];
}

function rawTcpDial(host: string, port: number): Promise<SocketLike> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    const onError = (error: Error): void => reject(error);
    socket.once('connect', () => {
      socket.removeListener('error', onError);
      resolve(socket as unknown as SocketLike);
    });
    socket.once('error', onError);
  });
}

// ---------------------------------------------------------------------------
// Scenario execution against the real service layer
// ---------------------------------------------------------------------------

interface ScenarioObservations {
  resolveCount: number;
  policyDialCount: number;
  probeConnectCount: number;
  probeConnectHostsAreIp: boolean;
  probeConnectAllPinned: boolean;
  evidenceLogLines: number;
}

interface ScenarioResult {
  id: string;
  runId: string;
  serviceError: string | null; // PERMISSION_DENIED | RESOURCE_EXHAUSTED | null
  failureReasonCode: string | null; // policy reason code (ADDRESS_DENIED, ...)
  unexpectedError: string | null;
  outcome: string | null; // probe-level complete | inconclusive
  elapsedMs: number;
  evidence: Record<string, unknown> | null; // domain-shape EvidenceBundle JSON
  observations: ScenarioObservations;
}

interface ScenarioSpec {
  readonly id: string;
  readonly host: string;
  readonly port: number;
  readonly path: string;
  readonly credentialRef: string;
}

const SCENARIOS: readonly ScenarioSpec[] = [
  { id: 'confirmed', host: 'rtsp-weak', port: 8554, path: '/stream', credentialRef: 'camera-admin-001' },
  { id: 'fixed', host: 'rtsp-fixed', port: 8554, path: '/stream', credentialRef: 'camera-fixed-001' },
  { id: 'noauth', host: 'rtsp-noauth', port: 8554, path: '/stream', credentialRef: 'camera-noauth-001' },
  {
    id: 'derived-synthetic',
    host: 'rtsp-fixture-synthetic',
    port: 18557,
    path: '/stream',
    credentialRef: 'camera-synthetic-001',
  },
  { id: 'basic-only', host: 'rtsp-fixture-basic', port: 18554, path: '/stream', credentialRef: 'camera-basic-001' },
  {
    id: 'malformed-challenge',
    host: 'rtsp-fixture-malchallenge',
    port: 18555,
    path: '/stream',
    credentialRef: 'camera-malchallenge-001',
  },
  { id: 'malformed-sdp', host: 'rtsp-fixture-malsdp', port: 18556, path: '/stream', credentialRef: 'camera-malsdp-001' },
  { id: 'dns-denied', host: 'mtx-backend', port: 8554, path: '/stream', credentialRef: 'camera-denied-001' },
  { id: 'connection-refused', host: 'rtsp-weak', port: 8555, path: '/stream', credentialRef: 'camera-refused-001' },
  { id: 'blackhole', host: 'rtsp-blackhole', port: 8554, path: '/stream', credentialRef: 'camera-blackhole-001' },
];

interface ScenarioDeps {
  readonly config: ServiceConfig;
  readonly gate: ProbeGate;
  readonly observations: ScenarioObservations;
  readonly runId: string;
}

function buildService(deps: ScenarioDeps): {
  service: RtspEvidenceService;
  probeOutcome: () => string | null;
  failure: () => FailureArtifact | null;
} {
  let probeOutcome: string | null = null;
  let lastFailure: FailureArtifact | null = null;
  let evidenceLogLines = 0;
  let pinnedIp: string | null = null;
  let evidenceCounter = 0;
  let auditCounter = 0;
  let failureCounter = 0;

  const service = createRtspEvidenceService({
    config: deps.config,
    gate: deps.gate,
    resolveDns: (host: string): string[] => {
      deps.observations.resolveCount += 1;
      return resolveHostSync(host);
    },
    dial: (dialPinnedIp: string): unknown => {
      deps.observations.policyDialCount += 1;
      pinnedIp = dialPinnedIp;
      return undefined;
    },
    probe: async (input: ProbeInput): Promise<ProbeResult> => {
      const connectHosts: string[] = [];
      const result = await runProbe({
        ...input,
        dial: async (connectHost: string, port: number): Promise<SocketLike> => {
          connectHosts.push(connectHost);
          return await rawTcpDial(connectHost, port);
        },
      });
      probeOutcome = result.outcome;
      deps.observations.probeConnectCount = connectHosts.length;
      deps.observations.probeConnectHostsAreIp =
        connectHosts.every((host) => isIP(host) !== 0);
      deps.observations.probeConnectAllPinned =
        pinnedIp !== null && connectHosts.every((host) => host === pinnedIp);
      return result;
    },
    writeFailureArtifact: (artifact: FailureArtifact): void => {
      lastFailure = artifact;
    },
    writeEvidenceLog: (): void => {
      evidenceLogLines += 1;
    },
    generateEvidenceId: (): string => {
      evidenceCounter += 1;
      return `ev-${deps.runId}-${evidenceCounter}`;
    },
    generateAuditEventId: (): string => {
      auditCounter += 1;
      return `aud-${deps.runId}-${auditCounter}`;
    },
    generateFailureId: (): string => {
      failureCounter += 1;
      return `fail-${deps.runId}-${failureCounter}`;
    },
  });

  return {
    service,
    probeOutcome: () => probeOutcome,
    failure: () => lastFailure,
  };
}

function freshObservationsValue(): ScenarioObservations {
  return {
    resolveCount: 0,
    policyDialCount: 0,
    probeConnectCount: 0,
    probeConnectHostsAreIp: true, // vacuous for zero dials
    probeConnectAllPinned: true, // vacuous for zero dials
    evidenceLogLines: 0,
  };
}

function isoFromTimestamp(timestamp: Timestamp | undefined): string {
  const value = timestamp ?? timestampNow();
  return new Date(Number(value.seconds) * 1000 + value.nanos / 1e6).toISOString();
}

// EvidenceBundle -> the snake_case domain JSON shape parsed by the Go side
// (internal/domain.ParseEvidenceBundle): lowercase enum names, and every
// attempt field always present — the Go strict shape check walks the struct
// shape and requires all fields; absent optionals are null (mirroring what
// encoding/json emits for the nil pointer fields of domain.Attempt).
function bundleToDomainJson(bundle: EvidenceBundle): Record<string, unknown> {
  const probe = bundle.probe;
  if (probe === undefined) {
    throw new Error('evidence bundle carries no probe spec');
  }
  const attempts = bundle.attempts.map((attempt) => {
    // The Go domain schema types latency_ms as uint32 (whole milliseconds);
    // performance.now() yields fractional values that must be rounded.
    const latency = attempt.latencyMs === undefined ? null : Math.round(attempt.latencyMs);
    return {
      id: attempt.id,
      kind: AttemptKind[attempt.kind].toLowerCase(),
      outcome: AttemptOutcome[attempt.outcome].toLowerCase(),
      rtsp_status: attempt.rtspStatus === undefined ? null : attempt.rtspStatus,
      auth_scheme:
        attempt.authScheme === undefined ? null : AuthScheme[attempt.authScheme].toLowerCase(),
      realm_fingerprint: attempt.realmFingerprint ?? null,
      sdp_valid: attempt.sdpValid === undefined ? null : attempt.sdpValid,
      error_class:
        attempt.errorClass === undefined ? null : ErrorClass[attempt.errorClass].toLowerCase(),
      latency_ms: latency,
    };
  });
  return {
    schema_version: bundle.schemaVersion,
    evidence_id: bundle.evidenceId,
    run_id: bundle.runId,
    fingerprint_key_id: bundle.fingerprintKeyId,
    target_fingerprint: bundle.targetFingerprint,
    probe: {
      protocol: probe.protocol,
      method: probe.method,
      timeout_ms: probe.timeoutMs,
      credential_groups: probe.credentialGroups,
      max_network_round_trips: probe.maxNetworkRoundTrips,
    },
    attempts,
    collector_version: bundle.collectorVersion,
    collected_at: isoFromTimestamp(bundle.collectedAt),
  };
}

async function runScenario(spec: ScenarioSpec, gate: ProbeGate): Promise<ScenarioResult> {
  const runId = `run-lab-${spec.id}`;
  const observations = freshObservationsValue();
  const built = buildService({ config: CONFIG, gate, observations, runId });
  const request = create(RetestRTSPWeakCredentialRequestSchema, {
    runId,
    scopeId: SCOPE_ID,
    authorizationReceiptRef: 'receipt-lab-e2e',
    targetAlias: '',
    host: spec.host,
    port: spec.port,
    path: spec.path,
    credentialRef: spec.credentialRef,
    attemptTimeoutMs: FIXED_ATTEMPT_TIMEOUT_MS,
    totalTimeoutMs: FIXED_TOTAL_TIMEOUT_MS,
  });

  const started = performance.now();
  try {
    const response = await built.service.retestRTSPWeakCredential(request);
    observations.evidenceLogLines = 1;
    return {
      id: spec.id,
      runId,
      serviceError: null,
      failureReasonCode: null,
      unexpectedError: null,
      outcome: built.probeOutcome(),
      elapsedMs: Math.round(performance.now() - started),
      evidence: response.evidence === undefined ? null : bundleToDomainJson(response.evidence),
      observations,
    };
  } catch (error) {
    if (error instanceof ServiceError) {
      return {
        id: spec.id,
        runId,
        serviceError: error.code,
        failureReasonCode: built.failure()?.reason_code ?? null,
        unexpectedError: null,
        outcome: null,
        elapsedMs: Math.round(performance.now() - started),
        evidence: null,
        observations,
      };
    }
    return {
      id: spec.id,
      runId,
      serviceError: null,
      failureReasonCode: null,
      unexpectedError: error instanceof Error ? error.message : String(error),
      outcome: null,
      elapsedMs: Math.round(performance.now() - started),
      evidence: null,
      observations,
    };
  }
}

// Concurrency pair: request 1 holds the single-probe gate on the silent
// blackhole for its whole attempt budget; request 2 (targeting the counter
// fixture) must be refused by the gate before any credential, DNS or target
// work — the counter fixture observes zero connections.
async function runConcurrencyScenario(gate: ProbeGate): Promise<[ScenarioResult, ScenarioResult]> {
  const busyRunId = 'run-lab-concurrency-busy';
  const refusedRunId = 'run-lab-concurrency-refused';

  const busyObs = freshObservationsValue();
  const refusedObs = freshObservationsValue();
  const busy = buildService({ config: CONFIG, gate, observations: busyObs, runId: busyRunId });
  const refused = buildService({ config: CONFIG, gate, observations: refusedObs, runId: refusedRunId });

  const busyRequest = create(RetestRTSPWeakCredentialRequestSchema, {
    runId: busyRunId,
    scopeId: SCOPE_ID,
    authorizationReceiptRef: 'receipt-lab-e2e',
    targetAlias: '',
    host: 'rtsp-blackhole',
    port: 8554,
    path: '/stream',
    credentialRef: 'camera-blackhole-001',
    attemptTimeoutMs: FIXED_ATTEMPT_TIMEOUT_MS,
    totalTimeoutMs: FIXED_TOTAL_TIMEOUT_MS,
  });
  const refusedRequest = create(RetestRTSPWeakCredentialRequestSchema, {
    runId: refusedRunId,
    scopeId: SCOPE_ID,
    authorizationReceiptRef: 'receipt-lab-e2e',
    targetAlias: '',
    host: 'rtsp-fixture-counter',
    port: 18558,
    path: '/stream',
    credentialRef: 'camera-counter-001',
    attemptTimeoutMs: FIXED_ATTEMPT_TIMEOUT_MS,
    totalTimeoutMs: FIXED_TOTAL_TIMEOUT_MS,
  });

  // gate.run acquires synchronously at invocation, so the second call is
  // refused deterministically before the first probe performs any work.
  const busyStarted = performance.now();
  const busyPromise = busy.service.retestRTSPWeakCredential(busyRequest);
  const refusedStarted = performance.now();
  const refusedPromise = refused.service.retestRTSPWeakCredential(refusedRequest);
  const [busyResult, refusedResult] = await Promise.allSettled([busyPromise, refusedPromise]);

  return [
    resultFromSettled('concurrency-busy', busyRunId, busyStarted, busyResult, busy.probeOutcome(), busyObs),
    resultFromSettled('concurrency-refused', refusedRunId, refusedStarted, refusedResult, refused.probeOutcome(), refusedObs),
  ];
}

function resultFromSettled(
  id: string,
  runId: string,
  started: number,
  settled: PromiseSettledResult<{ evidence?: EvidenceBundle }>,
  outcome: string | null,
  observations: ScenarioObservations,
): ScenarioResult {
  if (settled.status === 'fulfilled') {
    observations.evidenceLogLines = 1;
    return {
      id,
      runId,
      serviceError: null,
      failureReasonCode: null,
      unexpectedError: null,
      outcome,
      elapsedMs: Math.round(performance.now() - started),
      evidence:
        settled.value.evidence === undefined ? null : bundleToDomainJson(settled.value.evidence),
      observations,
    };
  }
  const error = settled.reason;
  if (error instanceof ServiceError) {
    return {
      id,
      runId,
      serviceError: error.code,
      failureReasonCode: null,
      unexpectedError: null,
      outcome: null,
      elapsedMs: Math.round(performance.now() - started),
      evidence: null,
      observations,
    };
  }
  return {
    id,
    runId,
    serviceError: null,
    failureReasonCode: null,
    unexpectedError: error instanceof Error ? error.message : String(error),
    outcome: null,
    elapsedMs: Math.round(performance.now() - started),
    evidence: null,
    observations,
  };
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const fixtures = await startFixtures();
  const gate = createProbeGate();

  const scenarios: ScenarioResult[] = [];
  for (const spec of SCENARIOS) {
    scenarios.push(await runScenario(spec, gate));
  }
  const [busy, refused] = await runConcurrencyScenario(gate);
  scenarios.push(busy, refused);

  const report = {
    schema: 'reprobe.lab.e2e.driver.v1',
    scenarios,
    fixtures,
  };
  // Exit after the report is flushed: the fixture listeners would otherwise
  // keep the event loop alive and the driver would never terminate.
  process.stdout.write(`${JSON.stringify(report)}\n`, () => process.exit(0));
}

void main();
