// ---------------------------------------------------------------------------
// Non-blocking single-probe capacity gate (SAF-004)
//
// At most one probe may be active per instance. When the gate is held, a
// second concurrent request is answered immediately with ResourceExhausted
// semantics — it is never queued and its probe function is never invoked, so
// the refused request performs zero credential lookups, zero DNS resolutions
// and zero target requests. The gate is released when the probe ends, whether
// it succeeds, fails or times out.
//
// v1 pins the instance to a single long-running process; the in-process gate
// is the second defensive boundary behind the dispatcher probe lease.
// ---------------------------------------------------------------------------

export type GateBusy = {
  readonly ok: false;
  readonly code: 'RESOURCE_EXHAUSTED';
  readonly message: string;
};

export type GateSuccess<T> = {
  readonly ok: true;
  readonly value: T;
};

export type GateRunResult<T> = GateSuccess<T> | GateBusy;

export interface ProbeGate {
  readonly isBusy: () => boolean;
  readonly acquire: () => boolean;
  readonly release: () => void;
  readonly run: <T>(fn: () => T | Promise<T>) => Promise<GateRunResult<T>>;
}

const BUSY: GateBusy = Object.freeze({
  ok: false,
  code: 'RESOURCE_EXHAUSTED',
  message: 'another probe is already active; this request is not queued',
});

export function createProbeGate(): ProbeGate {
  let active = false;

  const acquire = (): boolean => {
    if (active) return false;
    active = true;
    return true;
  };

  const release = (): void => {
    active = false;
  };

  return {
    isBusy: () => active,
    acquire,
    release,
    async run<T>(fn: () => T | Promise<T>): Promise<GateRunResult<T>> {
      // Acquire happens synchronously at invocation: the gate is held before
      // any credential/DNS/target work can start, and the second caller is
      // answered without waiting for the first probe.
      if (!acquire()) return BUSY;
      try {
        const value = await fn();
        return { ok: true, value };
      } finally {
        // Success, failure and timeout all pass through this exit path.
        release();
      }
    },
  };
}
