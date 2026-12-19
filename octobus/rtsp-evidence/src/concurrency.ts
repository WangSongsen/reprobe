// ---------------------------------------------------------------------------
// 非阻塞的单 probe 容量 gate（SAF-004）
//
// 每个实例同一时刻至多允许一个 probe 处于活动状态。
// gate 被占用时，第二个并发请求立即以 ResourceExhausted 语义
// 应答 —— 它不会被排队，其 probe 函数也永远不会被调用，
// 因此被拒绝的请求执行零次 credential 查询、零次 DNS 解析、
// 零次目标请求。probe 结束时释放 gate，
// 无论成功、失败还是超时。
//
// v1 将实例固定为单个长期运行进程；进程内 gate 是 dispatcher probe lease
// 之后的第二道防御边界。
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
      // Acquire 在调用时同步发生：gate 在任何 credential/DNS/target
      // 工作开始之前就已持有，第二个调用者无需等待第一个 probe
      // 即得到应答。
      if (!acquire()) return BUSY;
      try {
        const value = await fn();
        return { ok: true, value };
      } finally {
        // 成功、失败与超时都经由这条退出路径。
        release();
      }
    },
  };
}
