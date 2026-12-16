import { describe, expect, it, vi } from 'vitest';
import { create } from '@bufbuild/protobuf';
import { EvidenceBundleSchema, RetestRTSPWeakCredentialRequestSchema, type EvidenceBundle, type RetestRTSPWeakCredentialRequest } from '../../../gen/ts/reprobe/v1/reprobe_pb.js';
import { timestampFromDate } from '@bufbuild/protobuf/wkt';

import { DEFAULT_BUDGETS, type ServiceConfig } from '../src/config.js';
import { createProbeGate } from '../src/concurrency.js';
import type { CredentialRecord, TargetTuple } from '../src/policy.js';
import type { ProbeInput } from '../src/probe.js';
import {
  ServiceError,
  createRtspEvidenceService,
  type EvidenceServiceDeps,
  type FailureArtifact,
} from '../src/service.js';

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

const TARGET: TargetTuple = { host: 'rtsp-weak', port: 8554, path: '/stream' };
const CRED: CredentialRecord = {
  username: 'operator1',
  password: 'hunter2',
  scopeId: 'docker-lab',
  target: TARGET,
};
const REF = 'camera-001';
// A second credential bound to a target that is NOT in the allowlist: this
// is the only way to reach the ALLOWLIST_DENIED branch, because the
// credential-target binding check runs before the allowlist check.
const OUTSIDE_TARGET: TargetTuple = { host: 'rtsp-open', port: 8554, path: '/stream' };
const OUTSIDE_REF = 'camera-outside';
const OUTSIDE_CRED: CredentialRecord = {
  username: 'operator1',
  password: 'hunter2',
  scopeId: 'docker-lab',
  target: OUTSIDE_TARGET,
};
const RECEIPT = 'tok-test-receipt-xyz';
const SECRETS = ['operator1', 'hunter2', RECEIPT, 'rtsp-weak'];

function assertNoSecrets(text: string): void {
  for (const secret of SECRETS) {
    expect(text).not.toContain(secret);
  }
}

function makeRequest(overrides: Partial<RetestRTSPWeakCredentialRequest> = {}): RetestRTSPWeakCredentialRequest {
  return create(RetestRTSPWeakCredentialRequestSchema, {
    runId: 'run-20261216-001',
    scopeId: 'docker-lab',
    authorizationReceiptRef: RECEIPT,
    targetAlias: 'lab-camera-01',
    host: 'rtsp-weak',
    port: 8554,
    path: '/stream',
    credentialRef: REF,
    attemptTimeoutMs: 3000,
    totalTimeoutMs: 20000,
    ...overrides,
  });
}

const FAKE_BUNDLE: EvidenceBundle = create(EvidenceBundleSchema, {
  schemaVersion: 'reprobe.evidence.v1',
  evidenceId: 'ev-fake-0001',
  runId: 'run-20261216-001',
  fingerprintKeyId: 'v1',
  targetFingerprint: `hmac-sha256:v1:${'a'.repeat(64)}`,
  probe: { protocol: 'rtsp', method: 'DESCRIBE', timeoutMs: 3000, credentialGroups: 3, maxNetworkRoundTrips: 6 },
  attempts: [],
  collectorVersion: 'rtsp-evidence-0.1.0',
  collectedAt: timestampFromDate(new Date('2026-12-16T00:00:00Z')),
});

interface Harness {
  readonly service: ReturnType<typeof createRtspEvidenceService>;
  readonly deps: EvidenceServiceDeps;
  readonly probe: ReturnType<typeof vi.fn<(input: ProbeInput) => Promise<{ bundle: EvidenceBundle; outcome: 'complete'; elapsedMs: number }>>>;
  readonly dial: ReturnType<typeof vi.fn>;
  readonly resolveDns: ReturnType<typeof vi.fn>;
  readonly writeFailureArtifact: ReturnType<typeof vi.fn>;
  readonly writeEvidenceLog: ReturnType<typeof vi.fn>;
  readonly credentials: Map<string, CredentialRecord>;
}

function makeHarness(overrides: Partial<EvidenceServiceDeps> = {}): Harness {
  const credentials = new Map<string, CredentialRecord>([
    [REF, CRED],
    [OUTSIDE_REF, OUTSIDE_CRED],
  ]);
  const config: ServiceConfig = {
    allowlist: [TARGET],
    specialHosts: new Set(),
    budgets: DEFAULT_BUDGETS,
    credentials,
    fingerprintHmacKey: 'test-hmac-key',
    fingerprintHmacKeyId: 'v1',
  };
  const probe = vi.fn(async (_input: ProbeInput) => ({
    bundle: FAKE_BUNDLE,
    outcome: 'complete' as const,
    elapsedMs: 7,
  }));
  const dial = vi.fn();
  const resolveDns = vi.fn((_host: string) => ['203.0.113.7']);
  const writeFailureArtifact = vi.fn();
  const writeEvidenceLog = vi.fn();
  const deps: EvidenceServiceDeps = {
    config,
    gate: createProbeGate(),
    resolveDns,
    dial,
    probe,
    writeFailureArtifact,
    writeEvidenceLog,
    generateEvidenceId: () => 'ev-test-0001',
    generateAuditEventId: () => 'ae-test-0001',
    generateFailureId: () => 'fail-test-0001',
    ...overrides,
  };
  return {
    service: createRtspEvidenceService(deps),
    deps,
    probe,
    dial,
    resolveDns,
    writeFailureArtifact,
    writeEvidenceLog,
    credentials,
  };
}

async function expectDenied(
  promise: Promise<unknown>,
  code: 'PERMISSION_DENIED' | 'RESOURCE_EXHAUSTED',
): Promise<ServiceError> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(ServiceError);
  const serviceError = caught as ServiceError;
  expect(serviceError.code).toBe(code);
  return serviceError;
}

// ---------------------------------------------------------------------------
// happy path
// ---------------------------------------------------------------------------

describe('createRtspEvidenceService', () => {
  it('exposes exactly the RetestRTSPWeakCredential method binding', () => {
    const { service } = makeHarness();
    expect(Object.keys(service)).toEqual(['retestRTSPWeakCredential']);
  });

  it('returns the evidence bundle with a generated audit event id', async () => {
    const harness = makeHarness();

    const response = await harness.service.retestRTSPWeakCredential(makeRequest());

    expect(response.evidence).toBe(FAKE_BUNDLE);
    expect(response.auditEventId).toBe('ae-test-0001');

    // The probe ran with the pinned IP and the policy-approved credential.
    expect(harness.probe).toHaveBeenCalledTimes(1);
    const input = harness.probe.mock.calls[0]?.[0] as ProbeInput;
    expect(input.target).toEqual({ host: 'rtsp-weak', connectHost: '203.0.113.7', port: 8554, path: '/stream' });
    expect(input.credential).toBe(CRED);
    expect(input.roundTripTimeoutMs).toBe(3000);
    expect(input.totalTimeoutMs).toBe(20000);
    expect(input.runId).toBe('run-20261216-001');
    expect(input.evidenceId).toBe('ev-test-0001');
    expect(input.fingerprintKeyId).toBe('v1');
    expect(input.fingerprintKey).toBe('test-hmac-key');
    expect(input.targetFingerprint).toMatch(/^hmac-sha256:v1:[0-9a-f]{64}$/);

    // The policy dial checkpoint ran once, against the pinned address.
    expect(harness.dial).toHaveBeenCalledTimes(1);
    expect(harness.dial).toHaveBeenCalledWith('203.0.113.7', 'rtsp-weak', 8554, '/stream');

    // One sanitized NDJSON evidence line, no secrets.
    expect(harness.writeEvidenceLog).toHaveBeenCalledTimes(1);
    const line = harness.writeEvidenceLog.mock.calls[0]?.[0] as string;
    expect(line.endsWith('\n')).toBe(true);
    const parsed = JSON.parse(line) as Record<string, unknown>;
    expect(parsed).toMatchObject({
      method: 'RetestRTSPWeakCredential',
      run_id: 'run-20261216-001',
      evidence_id: 'ev-test-0001',
      audit_event_id: 'ae-test-0001',
      outcome: 'complete',
      elapsed_ms: 7,
    });
    assertNoSecrets(line);
  });

  it('caps the probe budgets at the service configuration', async () => {
    const harness = makeHarness({
      config: {
        allowlist: [TARGET],
        specialHosts: new Set(),
        budgets: { roundTripTimeoutMs: 2000, totalTimeoutMs: 10000, maxCredentialGroups: 3, maxNetworkRoundTrips: 6 },
        credentials: new Map([[REF, CRED]]),
        fingerprintHmacKey: 'test-hmac-key',
        fingerprintHmacKeyId: 'v1',
      },
    });

    await harness.service.retestRTSPWeakCredential(makeRequest());

    const input = harness.probe.mock.calls[0]?.[0] as ProbeInput;
    expect(input.roundTripTimeoutMs).toBe(2000);
    expect(input.totalTimeoutMs).toBe(10000);
  });
});

// ---------------------------------------------------------------------------
// dual-channel rejection
// ---------------------------------------------------------------------------

describe('createRtspEvidenceService: PermissionDenied channel', () => {
  function expectPermissionDeniedWith(
    harness: Harness,
    request: RetestRTSPWeakCredentialRequest,
    reasonCode: string,
  ): Promise<ServiceError> {
    return expectDenied(harness.service.retestRTSPWeakCredential(request), 'PERMISSION_DENIED').then(
      async (error) => {
        expect(harness.writeFailureArtifact).toHaveBeenCalledTimes(1);
        const artifact = harness.writeFailureArtifact.mock.calls[0]?.[0] as FailureArtifact;
        expect(artifact).toMatchObject({
          schema: 'reprobe.failure.v1',
          method: 'RetestRTSPWeakCredential',
          failure_id: 'fail-test-0001',
          run_id: 'run-20261216-001',
          reason_code: reasonCode,
          evidence: false,
        });
        expect(artifact.occurred_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
        // The artifact and the error never carry secrets or target addresses.
        assertNoSecrets(JSON.stringify(artifact));
        assertNoSecrets(error.message);
        // Zero target operations on denial.
        expect(harness.probe).not.toHaveBeenCalled();
        expect(harness.dial).not.toHaveBeenCalled();
        expect(harness.writeEvidenceLog).not.toHaveBeenCalled();
        return error;
      },
    );
  }

  it('denies an unknown credential ref with zero credential/DNS/target work', async () => {
    const harness = makeHarness();
    const error = await expectPermissionDeniedWith(
      harness,
      makeRequest({ credentialRef: 'missing-001' }),
      'CREDENTIAL_NOT_FOUND',
    );
    expect(error.message).toContain('missing-001');
    expect(harness.resolveDns).not.toHaveBeenCalled();
  });

  it('denies a target outside the allowlist and records the target fingerprint', async () => {
    const harness = makeHarness();
    await expectPermissionDeniedWith(
      harness,
      makeRequest({ host: 'rtsp-open', credentialRef: OUTSIDE_REF }),
      'ALLOWLIST_DENIED',
    );
    const artifact = harness.writeFailureArtifact.mock.calls[0]?.[0] as FailureArtifact;
    expect(artifact.target_fingerprint).toMatch(/^hmac-sha256:v1:[0-9a-f]{64}$/);
    expect(harness.resolveDns).not.toHaveBeenCalled();
  });

  it('denies a target whose DNS resolution pins a special address', async () => {
    const harness = makeHarness({ resolveDns: vi.fn(() => ['127.0.0.1']) });
    await expectPermissionDeniedWith(harness, makeRequest(), 'ADDRESS_DENIED');
    const artifact = harness.writeFailureArtifact.mock.calls[0]?.[0] as FailureArtifact;
    expect(artifact.message).not.toContain('127.0.0.1');
    expect(harness.dial).not.toHaveBeenCalled();
  });

  it('denies requests that would amplify the v1 budgets', async () => {
    const attemptHarness = makeHarness();
    await expectPermissionDeniedWith(
      attemptHarness,
      makeRequest({ attemptTimeoutMs: 9999 }),
      'REQUEST_INVALID',
    );
    expect(attemptHarness.probe).not.toHaveBeenCalled();

    const totalHarness = makeHarness();
    await expectPermissionDeniedWith(
      totalHarness,
      makeRequest({ totalTimeoutMs: 40000 }),
      'REQUEST_INVALID',
    );
    expect(totalHarness.probe).not.toHaveBeenCalled();
  });

  it('denies a request without an authorization receipt', async () => {
    const harness = makeHarness();
    await expectPermissionDeniedWith(
      harness,
      makeRequest({ authorizationReceiptRef: '' }),
      'REQUEST_INVALID',
    );
  });

  it('denies a malformed run id and never echoes it into the artifact', async () => {
    const harness = makeHarness();
    await expectDenied(
      harness.service.retestRTSPWeakCredential(makeRequest({ runId: 'bad\nid' })),
      'PERMISSION_DENIED',
    );
    const artifact = harness.writeFailureArtifact.mock.calls[0]?.[0] as FailureArtifact;
    expect(artifact.run_id).toBe('[invalid]');
    assertNoSecrets(JSON.stringify(artifact));
    expect(harness.probe).not.toHaveBeenCalled();
  });
});

describe('createRtspEvidenceService: ResourceExhausted channel', () => {
  it('fails fast with zero pre-operations when the gate is busy', async () => {
    class CountingCredentials extends Map<string, CredentialRecord> {
      readonly getCalls: string[] = [];
      override get(key: string): CredentialRecord | undefined {
        this.getCalls.push(key);
        return super.get(key);
      }
    }
    const credentials = new CountingCredentials([[REF, CRED]]);
    const harness = makeHarness({
      config: {
        allowlist: [TARGET],
        specialHosts: new Set(),
        budgets: DEFAULT_BUDGETS,
        credentials,
        fingerprintHmacKey: 'test-hmac-key',
        fingerprintHmacKeyId: 'v1',
      },
    });

    // Hold the gate with an in-flight probe.
    let release!: () => void;
    const blocker = new Promise<void>((resolve) => {
      release = resolve;
    });
    const firstRun = harness.deps.gate.run(() => blocker);

    const error = await expectDenied(
      harness.service.retestRTSPWeakCredential(makeRequest()),
      'RESOURCE_EXHAUSTED',
    );

    // The refused request performed zero credential, DNS and target work,
    // wrote no artifacts and was answered while the first probe was still
    // in flight.
    expect(credentials.getCalls).toHaveLength(0);
    expect(harness.resolveDns).not.toHaveBeenCalled();
    expect(harness.dial).not.toHaveBeenCalled();
    expect(harness.probe).not.toHaveBeenCalled();
    expect(harness.writeFailureArtifact).not.toHaveBeenCalled();
    expect(harness.writeEvidenceLog).not.toHaveBeenCalled();
    assertNoSecrets(error.message);

    release();
    await firstRun;

    // The gate is reusable after the first probe ends.
    await expect(harness.service.retestRTSPWeakCredential(makeRequest())).resolves.toMatchObject({
      auditEventId: 'ae-test-0001',
    });
    expect(harness.probe).toHaveBeenCalledTimes(1);
  });
});

describe('createRtspEvidenceService: gate lifecycle', () => {
  it('releases the gate after a PermissionDenied and stays usable', async () => {
    const harness = makeHarness();
    await expectDenied(
      harness.service.retestRTSPWeakCredential(makeRequest({ credentialRef: 'missing-001' })),
      'PERMISSION_DENIED',
    );
    expect(harness.deps.gate.isBusy()).toBe(false);

    await expect(harness.service.retestRTSPWeakCredential(makeRequest())).resolves.toMatchObject({
      auditEventId: 'ae-test-0001',
    });
    expect(harness.probe).toHaveBeenCalledTimes(1);
  });
});
