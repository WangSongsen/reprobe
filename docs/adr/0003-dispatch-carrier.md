# ADR 0003 — 调度载体决策：原生 scheduler script vs 外部 launcher

- **状态：** 已接受（原生路径为主，launcher 保留为兜底）
- **日期：** 2026-12-18
- **涉及设计：** spec §5.1、§16.3（H1 前置）

## 背景

设计要求非手动触发"先运行确定性 dispatcher，再决定是否启动 Agent"，且
空队列/`busy`/幂等复用路径的 provider 调用必须为 0。两条候选载体：

1. **原生路径**：agent-compose scheduler 的 JS script + `scheduler.shell`/`scheduler.exec`
   command cell 执行 `reprobe dispatch next --json`，按决策条件调用 `scheduler.agent`。
2. **兜底路径**：宿主 systemd service/timer 运行同一 dispatcher，仅在需模型 action 时
   通过 agent-compose CLI/API 启动 Agent。

## 决策

**采用原生路径**（`agent-compose.yml` 已落地），launcher 保留为文档化兜底
（`deploy/dispatcher/` 仅在原生路径实测失败时启用）。

## 证据（锁定版本 v2612.4.0）

- **上游契约核验**（2026-12-15，raw main）：官方设计文档列出 scheduler QJS 的
  `scheduler.exec`/`scheduler.shell`；CLI 手册区分 `run --command`（无 provider）
  与 `run --prompt`（调 provider）。"scheduler 必然先调 LLM"不是上游契约。
- **锁定版本源码级 spike**（`tests/upstream/agent-compose-command-smoke.sh`，
  归档 sha256 `cd953bbb...` 校验）：在 agent-compose v2612.4.0 源码内编译
  `TestReprobeScheduler`，实测六条路径——
  - `interval` 触发器按 wall-clock 真实计时 fire（waitForReprobeInterval 断言
    fire 时间不早于 interval）；
  - command cell 有独立 cell log 与 sandbox 链接；
  - empty/skipped/unavailable 路径 provider 增量 = 0、无 child Agent Run；
  - work 路径恰好 1 个 child Agent Run；
  - positive control 证明 fail-on-call 计数器有效（先显式调用一次确认计数）。
- **部署配置**：`agent-compose.yml` 的 scheduler script 内联 dispatcher-first 逻辑，
  对 cell 输出做严格 JSON 解析，解析失败即 fail（不静默 idle）。

## 已知缺口（fail-safe 维持）

- 真实 daemon 的 live wall-clock run 尚未在本机跑通：真实 sandbox 需要 guest
  镜像（docker 驱动），本机 Docker daemon 的代理配置失效（`registry-1.docker.io`
  timeout），镜像层拉取被阻塞。此缺口不改变载体决策——载体语义已由锁定版本
  源码级测试证明——但 FR-002/FR-003/FR-004 的部署级验收证据依赖解除该阻塞。
- 解除条件：Docker Desktop 代理指向 `http://127.0.0.1:7897`（或等价配置），
  或预先导入 guest 镜像；随后运行 `agent-compose up` + 一次真实 60s tick 观察。

## 后果

- 正：零 provider 的 no-op 路径由确定性代码保证，模型调用严格后置于 dispatcher。
- 负：真实 sandbox 运行证据暂缺（见上），验收矩阵中 FR-002/003/004 保持
  `unverified` 直到 live run 完成；launcher 兜底未实装（文档化）。
