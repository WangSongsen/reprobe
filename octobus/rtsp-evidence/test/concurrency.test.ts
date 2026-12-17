import { describe, expect, it, vi } from 'vitest';

import { createProbeGate, type GateRunResult } from '../src/concurrency.js';
import {
  authorizeProbe,
  type AuthorizeDeps,
  type CredentialRecord,
  type TargetTuple,
} from '../src/policy.js';

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function expectBusy<T>(result: GateRunResult<T>) {
  expect(result.ok).toBe(false);
  if (result.ok) throw new Error('expected busy result');
  expect(result.code).toBe('RESOURCE_EXHAUSTED');
  return result;
}

const SECRETS = ['operator1', 'hunter2', 'test-hmac-key', 'tok-xyz'];
function assertNoSecrets(text: string) {
  for (const secret of SECRETS) {
    expect(text).not.toContain(secret);
  }
}

const TARGET: TargetTuple = { host: 'rtsp-weak', port: 8554, path: '/stream' };
const CRED: CredentialRecord = {
  username: 'operator1',
  password: 'hunter2',
  scopeId: 'docker-lab',
  target: TARGET,
};
const REF = 'camera-001';

// ---------------------------------------------------------------------------
// gate semantics
// ---------------------------------------------------------------------------

describe('single-probe capacity gate', async () => {
  it('allows exactly one holder and releases for reuse', async () => {
    const gate = createProbeGate();
    expect(gate.isBusy()).toBe(false);
    expect(gate.acquire()).toBe(true);
    expect(gate.isBusy()).toBe(true);
    expect(gate.acquire()).toBe(false);
    gate.release();
    expect(gate.isBusy()).toBe(false);
    expect(gate.acquire()).toBe(true);
    gate.release();
  });

  it('passes through successful probe values', async () => {
    const gate = createProbeGate();
    const result = await gate.run(async () => 'done');
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error('expected success');
    expect(result.value).toBe('done');
    expect(gate.isBusy()).toBe(false);
  });

  it('rejects the second concurrent request immediately without queueing or invoking it', async () => {
    const gate = createProbeGate();
    const first = deferred<string>();
    let firstSettled = false;

    const firstRun = gate.run(() => {
      void first.promise.then(() => {
        firstSettled = true;
      });
      return first.promise;
    });

    const secondFn = vi.fn(() => 'never runs');
    const secondRun = await gate.run(secondFn);
    expectBusy(secondRun);
    expect(secondFn).not.toHaveBeenCalled();

    // The second request was answered while the first probe is still in flight
    // (non-blocking: it did not wait for the first probe to finish).
    expect(firstSettled).toBe(false);

    first.resolve('first done');
    await expect(firstRun).resolves.toEqual({ ok: true, value: 'first done' });
    expect(gate.isBusy()).toBe(false);

    // Gate is reusable after the probe ended.
    const thirdRun = await gate.run(async () => 'third done');
    expect(thirdRun).toEqual({ ok: true, value: 'third done' });
  });

  it('releases the gate when the probe fails', async () => {
    const gate = createProbeGate();
    await expect(gate.run(() => Promise.reject(new Error('probe failed')))).rejects.toThrow(
      'probe failed',
    );
    expect(gate.isBusy()).toBe(false);
    await expect(gate.run(async () => 'ok')).resolves.toEqual({ ok: true, value: 'ok' });
  });

  it('releases the gate when the probe times out', async () => {
    const gate = createProbeGate();
    const d = deferred<never>();
    const runPromise = gate.run(() => d.promise);
    d.reject(new Error('deadline exceeded'));
    await expect(runPromise).rejects.toThrow('deadline exceeded');
    expect(gate.isBusy()).toBe(false);
    await expect(gate.run(async () => 'ok')).resolves.toEqual({ ok: true, value: 'ok' });
  });

  it('serializes two simultaneous callers: exactly one acquires, the other is refused', async () => {
    const gate = createProbeGate();
    const d = deferred<string>();
    // Acquisition is synchronous at invocation: the first call holds the gate
    // before the second call is made.
    const firstRun = gate.run(() => d.promise);
    const secondRun = await gate.run(async () => 'second');
    expectBusy(secondRun);
    d.resolve('first');
    await expect(firstRun).resolves.toEqual({ ok: true, value: 'first' });
  });

  it('produces redaction-safe busy messages', async () => {
    const gate = createProbeGate();
    const d = deferred<string>();
    void gate.run(() => d.promise);
    const busy = await gate.run(async () => 'never');
    expectBusy(busy);
    assertNoSecrets(JSON.stringify(busy));
    d.resolve('done');
  });
});

// ---------------------------------------------------------------------------
// gate + policy integration: ResourceExhausted with zero pre-operations
// (SAF-004: the refused request performs no credential lookup, no DNS, no dial)
// ---------------------------------------------------------------------------

describe('gate precedes policy: zero pre-operations on refusal', async () => {
  function makeDeps() {
    class CountingCredentialMap extends Map<string, CredentialRecord> {
      readonly getCalls: string[] = [];
      override get(key: string): CredentialRecord | undefined {
        this.getCalls.push(key);
        return super.get(key);
      }
    }
    const credentials = new CountingCredentialMap([[REF, CRED]]);
    const dns = vi.fn((_host: string) => ['203.0.113.7']);
    const dial = vi.fn();
    const deps: AuthorizeDeps = {
      credentials,
      resolveDns: dns,
      dial,
      fingerprintKey: 'test-hmac-key',
      fingerprintKeyId: 'v1',
    };
    return { deps, credentials, dns, dial };
  }

  it('returns ResourceExhausted before credential lookup, DNS or dial when busy', async () => {
    const gate = createProbeGate();
    const firstProbe = deferred<string>();
    const firstRun = gate.run(() => firstProbe.promise);

    const { deps, credentials, dns, dial } = makeDeps();
    const result = await gate.run(async () =>
      await authorizeProbe(TARGET, 'docker-lab', REF, [TARGET], new Set(), deps),
    );
    expectBusy(result);
    // Zero pre-operations: the refused request never reached the policy layer.
    expect(credentials.getCalls).toHaveLength(0);
    expect(dns).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
    assertNoSecrets(JSON.stringify(result));

    firstProbe.resolve('done');
    await firstRun;
    // After the probe ends the same request shape can acquire the gate.
    const retry = await gate.run(async () =>
      await authorizeProbe(TARGET, 'docker-lab', REF, [TARGET], new Set(), deps),
    );
    expect(retry.ok).toBe(true);
  });
});
