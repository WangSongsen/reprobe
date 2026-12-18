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

## 实测证据（live daemon，2026-12-18 更新）

- **FR-002**：daemon 从锁定版本构建并部署（127.0.0.1:28080，bearer token），
  `project ls` 返回 reprobe 项目、retest agent 与 scheduler。
- **FR-003**：interval trigger 注册（`interval_ms: 60000`），首个 tick 在
  `next_fire_at` 后 8 ms 触发；后续 tick 持续产生 run。command cell 在 sticky
  sandbox 内执行 `./bin/reprobe dispatch next`。
- **FR-004**：queued 任务走完整链——dispatch 决策 `run_agent` →
  `scheduler.agent` 创建 child Agent Run → sandbox 内 claude-cli 经 daemon LLM
  facade 调 deepseek（`anthropic/v1/messages` 8+ 次 200，user-agent
  `claude-cli/2.1.337`）→ Agent 执行 retest 命令，OctoBus probe 失败（无 lab
  目标）时如实报告并拒绝撰写无证据建议。scheduler run 成功，result 为 Agent
  文本。daemon 日志零密钥（artifact key / octobus token / 模型凭据均无）。
- 触发提示词只含任务句柄与 run 标识（`任务句柄: lab-task-001`），任务内容与
  credential ref 未进入模型请求（FR-017 部署侧观察）。

## 部署要点（实测踩坑记录）

- **guest 镜像**：docker driver 缺省镜像 `debian:bookworm-slim` 需从 registry
  拉取；本机 Docker daemon 代理失效。解法：daemon 环境注入
  `DOCKER_DEFAULT_IMAGE=chaitin/agent-compose-guest:v2612.4.0`（版本锁定配套
  guest，已在本地镜像缓存），ensure-image 命中缓存不走网络。
- **workspace 必须 `mode: mount`**：file provider 默认 copy 语义会把整个仓库
  快照进 sandbox，`octobus/rtsp-evidence/node_modules/.bin/*` 的 symlink 导致
  物化失败（`file workspace symlink ... is not supported`）。mount 只对 file
  provider + docker driver 合法，直接 bind mount 宿主目录，symlink 与实时
  状态均保留。
- **sandbox 内二进制**：宿主是 darwin，sandbox 是 linux/arm64 guest；仓库
  `bin/reprobe` 需 `GOOS=linux GOARCH=arm64 CGO_ENABLED=0` 交叉编译，脚本用
  `./bin/reprobe`（`/bin/` 已 gitignore）。
- **回连地址**：sandbox 内 Agent 通过 `AGENT_COMPOSE_RUNTIME_BASE_URL` 回连
  daemon 的 LLM facade。该变量必须配在 **daemon 进程环境**（config.RuntimeBaseURL
  优先级最高）；agent env 里的同名变量对 scheduler.agent 路径实测无效。daemon
  保持 127.0.0.1 监听，容器经 `host.docker.internal` 回连（TCP 实测 OPEN），
  无需 0.0.0.0 暴露。OctoBus URL 同理：容器内 127.0.0.1 指向容器自身，须用
  `host.docker.internal:9000`。
- **lease 语义**：dispatch 的 claim 后若 retest 未 attach run owner，lease
  ownerless 永久 busy（fail-closed），实验污染需手动删除
  `artifacts/state/probe-lease.json`。

## 后果

- 正：零 provider 的 no-op 路径由确定性代码保证，模型调用严格后置于 dispatcher。
- 负：launcher 兜底未实装（文档化）；live run 依赖本机 Docker 与锁定 guest
  镜像的缓存状态。
