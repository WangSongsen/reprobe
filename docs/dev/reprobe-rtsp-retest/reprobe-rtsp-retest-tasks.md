---
complexity: complex
feature: reprobe-rtsp-retest
status: approved
---

# Reprobe 实现任务（SDD 转录自已批准实现计划）

> 来源：`docs/superpowers/plans/2026-12-16-reprobe-implementation-plan.md` Task 3~14 + 审查随行修正。
> TDD 铁律：每个任务先写一个聚焦失败测试 → 观察失败 → 最小实现 → 聚焦+包级测试通过 → 提交。
> 全局约束：不动 H1/H2 硬阻塞；`normalized_task_hash` 单一术语；`make test` 自 T3 起必须包含 Go/npm 测试。

## 任务依赖图

```text
T0 ──► T3 ──► T4 ──┬─► T5 ──► T6 ──► T7 ──► T10 ──► T13 ──► T14
                    │                    └──────────► T10
T3 ──► T8 ──► T9 ──┴─► T11（BLOCKED: H2 镜像 digest）
T9 ──► T12 ──► T13
```

---

## T0 — 审查随行修正（M3/L1）

- **complexity:** standard
- **provides:** `scripts/test-verify-toolchain.sh`、`scripts/verify-repo-boundary.sh`
- **consumes:** `scripts/verify-toolchain.sh`
- **TDD:**
  1. 在 `scripts/test-verify-toolchain.sh` 加两条失败用例：① 删除 THIRD_PARTY_NOTICES 中 SDK 许可决策句 → gate 必须失败；② SDK integrity 常量改一个字符 → gate 必须失败。先跑，观察两例当前是否被 gate 捕获（RED 预期：未被捕获）。
  2. 最小实现：让 `scripts/verify-toolchain.sh` 对决策句缺失与 integrity 不匹配都 exit 1（若已有能力则只需把用例补入回归脚本）。
  3. `scripts/verify-repo-boundary.sh` 的 tasks 样本路径 `pending|running|completed` 改为 spec §11.1 的 `inbox|processing|done|failed`，保持反向断言与注释同步。
  4. `bash scripts/test-verify-toolchain.sh && bash scripts/test-verify-repo-boundary.sh` 全绿后提交。
- **验收:** 两条新负向用例 GREEN；样本路径与 spec 一致；`git check-ignore tasks/inbox tasks/processing tasks/done tasks/failed` 各自命中根 .gitignore。

## T3 — 跨语言 RPC 契约单一事实源

- **complexity:** standard
- **provides:** `proto/reprobe/v1/retest.proto`、`buf.yaml`、`buf.gen.yaml`、`buf.lock`、`gen/go/reprobe/v1/*`、`gen/ts/reprobe/v1/*`、`tests/contract/proto_contract_test.go`、`tests/contract/generated_clean.sh`
- **consumes:** `go.mod`（module `github.com/WangSongsen/reprobe`）
- **TDD:**
  1. 契约测试：仅一个方法 `RetestRTSPWeakCredential`；请求/响应字段对齐 spec §6 且不含凭据值；拒绝额外暴露方法与枚举重编号。观察失败（descriptor 不存在）。
  2. 最小 proto + Buf 配置（`go_package` 用已冻结 module；本地插件、lockfile、不传 BSR）。
  3. `buf lint && buf build && buf generate && bash tests/contract/generated_clean.sh && go test ./tests/contract -count=1` 全绿（二次生成零 diff）。
  4. `make test` 并入 `go test ./...`（M4，此后每任务维持）。
- **验收:** 单一方法；生成物提交；工作树无差异；契约测试 PASS。

## T4 — 严格领域契约（task/evidence/result）

- **complexity:** standard
- **provides:** `internal/domain/*.go`、`tests/fixtures/domain/*.json`
- **consumes:** `gen/go/reprobe/v1/*`（T3）
- **TDD:**
  1. `ParseRetestTask`/`NormalizeTask` 表驱动失败测试：未知字段、重复键、`__proto__` 等 ref、非规范路径、缺失 scope、非法预算、未绑定目标——全部在任何网络能力调用前失败。观察失败。
  2. 实现解析与 `normalized_task_hash`（禁止 `input_hash`）；枚举显式类型；canonical JSON 哈希。
  3. EvidenceBundle/Result 条件 schema 组合表：`accepted` 必须协议成功+可解析 SDP；`rejected` 必须 401+可解析 Digest challenge；error_class 与 nullable 字段按契约。
  4. `go test ./internal/domain -count=1` 全绿后提交。
- **验收:** 未知字段/矛盾状态拒绝；哈希术语单一；组合表全 PASS。

## T5 — 可执行知识包与通用解释器

- **complexity:** complex
- **provides:** `knowledge/rules.schema.json`、`knowledge/rules.json`、`knowledge/provenance.md`、`internal/evaluator/*.go`、`tests/fixtures/rules/goldens.json`
- **consumes:** `internal/domain/*`（T4）
- **TDD:**
  1. 加载器拒绝测试：重复 ID/序号、未知事实路径/操作符、非 nullable 的 `eq(path,null)`、未标注 synthetic provenance、缺失 `unusable_fields`、散文条件。观察失败。
  2. 金标与反例：RTSP-AUTH-001~006 含 `CREDENTIAL_INDEPENDENT_ACCEPTANCE`；latency/TTL 类字段不影响 verdict。
  3. 通用解释器按声明顺序求值；禁止为单条规则写 Go switch；新事实路径必须版本化扩展。
  4. 消融：删除任一规则其金标退化；整包删除 fail closed；Prompt 变更不改变结果。
  5. `go test ./internal/evaluator -count=1` 全绿后提交。
- **验收:** 规则 JSON Schema + 解释器契约测试 PASS；消融测试可观察退化。

## T6 — 原子工件、完整性与两级幂等

- **complexity:** complex
- **provides:** `internal/artifacts/*.go`、`tests/fixtures/artifacts/`
- **consumes:** `internal/domain/*`（T4）
- **TDD:**
  1. 崩溃/篡改测试：rename 前、core 写后、probe-complete 后、completion 前四类崩溃窗口；残缺临时文件忽略；完整 core 不重复 probe；advisory/report 可恢复；篡改强制隔离 + 显式 `--force --reason`。
  2. Store API：`Begin/WriteCore/MarkProbeComplete/Finalize/Verify`；同目录临时文件 + fsync + 原子 rename + SHA-256 manifest + HMAC-SHA-256 指纹（独立运行时 key）。
  3. `go test ./internal/artifacts -race -count=1` 全绿后提交。
- **验收:** probe-complete 后恢复不二次认证；篡改只能 force 新 run 且审计保留。

## T7 — FIFO 调度、生命周期与 probe lease

- **complexity:** standard
- **provides:** `internal/dispatcher/*.go`、`internal/app/dispatch.go`、`cmd/reprobe/main.go`
- **consumes:** `internal/domain/*`（T4）、`internal/artifacts/*`（T6）
- **TDD:**
  1. 决策测试：`noop/run_agent/resume_advisory/busy/failed`；FIFO（created_at+task_id，不用 mtime）；原子 inbox→processing 领取；畸形任务隔离；完成归档；决策不含任何 LLM 侧目标数据。
  2. lease 崩溃窗口：有效 lease→`busy`；owner 与有效 probe-complete+manifest 重算一致→自动回收并写 `stale_after_probe`；无 owner/错配/无效 marker→fail closed 人工恢复；并发 dispatcher 至多一个 probe。
  3. 实现 `Next`/`ReconcileLease`；dispatcher 不触网、不调模型。
  4. `go run ./cmd/reprobe dispatch next --json` 空队列输出脱敏 `noop`、exit 0。`-race` 全绿后提交。
- **验收:** 并发单 lease；崩溃注入两场景行为符合 spec §11.2。

## T8 — OctoBus 策略边界（先于 RTSP 客户端）

- **complexity:** standard
- **provides:** `octobus/rtsp-evidence/{package.json,tsconfig.json,src/config.ts,src/policy.ts,src/concurrency.ts,src/service.ts,test/*.test.ts}`
- **consumes:** `gen/ts/reprobe/v1/*`（T3）、`package.json`/`package-lock.json`（T2）
- **TDD:**
  1. 策略测试（零请求 spy）：严格 config、own-property 查找、credential-target 绑定、授权 receipt、allowlist、IP 字面量、DNS pinning/重绑定防御、路径规范化、HMAC 指纹、脱敏——每个拒绝路径 dial/target spy 为 0。
  2. 并发测试：非阻塞单 probe 门禁；第二个并发 RPC 在凭据/DNS/目标前返回 `ResourceExhausted`，不排队。
  3. 最小实现：service 方法 + fake probe adapter；RPC 只绑 loopback/私有容器网；token 由 OctoBus 强制。
  4. `npm test --workspace octobus/rtsp-evidence` + secret 输出扫描全绿后提交。
- **验收:** 全部拒绝路径零目标请求；并发拒绝零前置操作。

## T9 — 最小 RTSP Digest 探针

- **complexity:** standard
- **provides:** `octobus/rtsp-evidence/src/rtsp/*`、`octobus/rtsp-evidence/src/probe.ts`、`octobus/rtsp-evidence/test/rtsp/*`、`octobus/rtsp-evidence/test/probe.test.ts`
- **consumes:** T8 的 policy/service 壳
- **TDD:**
  1. 解析与 Digest 向量测试：分片读、header 上限、畸形状态行、重复/冲突 challenge、qop/algorithm、nonce/cnonce/nc、超时、socket 关闭、RFC Digest 已知向量；Basic-only 永不发 Authorization。
  2. 三尝试因果测试：顺序匿名→历史→负向（同 username、密码学随机不等 password）；各一次；匿名成功即停。
  3. 实现：单调时钟 latency 口径（拨号前起计、DNS 失败 null、含 Digest 两往返）；3s/attempt、20s 总预算；只认 200+SDP 与 401+Digest。
  4. workspace 全绿后提交。
- **验收:** 抓包断言无 Basic；预算/资源释放测试 PASS。

## T10 — 确定性 CLI 工作流与报告

- **complexity:** standard
- **provides:** `internal/app/{retest,finalize,audit}.go`、`internal/report/*.go`、`tasks/examples/retest-task.example.json`
- **consumes:** `cmd/reprobe/main.go`（T7，Modify 注册新命令）、`gen/go/*`（T3）、`internal/artifacts/*`（T6）
- **TDD:**
  1. 用例测试：`enqueue/dispatch next/retest/advisory validate/finalize/audit/verify-run`；RPC 边界用 fake；策略/schema 失败写失败工件且必要路径零 RPC。
  2. 报告测试：advisory refs ⊆ evidence IDs 且不引入新事实；JSON/Markdown 含 verdict/reason/rule/scope/fingerprint/耗时/限制，无秘密与未授权目标细节。
  3. Cobra 命令薄壳；确定性逻辑在 internal；typed OctoBus client 接口注入。
  4. `go test ./internal/app ./internal/report -race -count=1` 全绿后提交。
- **验收:** 完整任务重跑复用结果；probe-complete 任务重跑只恢复派生步骤。

## T11 — Docker RTSP 靶场与端到端证据用例（BLOCKED: H2）

- **complexity:** complex
- **provides:** `deploy/lab/*`、`tests/e2e/lab_test.go`、`tests/e2e/packet_assertions.sh`
- **consumes:** T9、T10
- **precondition:** H2 解除——MediaMTX 镜像 digest 已按 ADR 0002 流程取得并替换 gate 阻塞块；此前 `--require-images` 保持 exit 1，不得用 tag 兜底。
- **TDD:**
  1. 失败 E2E 场景：confirmed/fixed/noauth/derived-synthetic/Basic-only/畸形 challenge/畸形 SDP/DNS 拒绝与重绑定/连接拒绝/黑洞/并发 RPC 拒绝。
  2. 固定 digest 靶场起后 `go test ./tests/e2e -run TestLabScenarios` 观察失败→实现。
  3. 内网 bridge、临时凭据不入库；抓包断言零 Basic、至多一次负向尝试、pinned-IP、每 attempt 独立连接、策略拒绝后零请求。
  4. 每场景 ≥100 样本才报 p95；不足只报中位数/最大值。
  5. `go test ./tests/e2e -count=2` 双跑全绿后提交。
- **验收:** 十类场景 verdict/reason/证据数正确且无 secret 泄漏。

## T12 — OctoBus 最小暴露集成

- **complexity:** complex
- **provides:** `deploy/octobus/*`、`tests/e2e/octobus_integration_test.go`、`docs/adr/0002-toolchain-and-upstream-versions.md`（Modify）
- **consumes:** T8、T9
- **precondition:** daemon 以已锁定的 npm 平台二进制本地运行可继续；**daemon 容器镜像 digest 属 H2 阻塞，未取得前验收记录标记 deferred，不得声明部署可复现。**
- **TDD:**
  1. catalog 与拒绝测试：capset 恰好暴露 `RetestRTSPWeakCredential`；无/错 token 失败；未绑定目标 `PermissionDenied`；并发第二个 `ResourceExhausted`；全部拒绝零目标请求。
  2. 幂等部署脚本：import service、单 long-running instance/单进程、最小 capset；禁 on-demand/scale-to-zero/多副本。
  3. status/catalog/audit 关联（run_id→User-Agent→access.log）、本地重启恢复、无公网端口。
  4. 全绿后提交。
- **验收:** catalog 白名单正反测试 + 审计关联 PASS。

## T13 — agent-compose 编排与零 provider no-op

- **complexity:** complex
- **provides:** `agent-compose.yml`、`prompts/advisory.md`、`tests/e2e/agent_compose_test.go`、`tests/e2e/provider_counter.mjs`、`docs/adr/0003-dispatch-carrier.md`、`deploy/dispatcher/*`（条件）
- **consumes:** T7、T10、T12
- **precondition:** H1 复测——对固定 agent-compose 版本完成真实 60 秒 wall-clock 触发 + 真实 sandbox/provider 验证；任一失败 ADR 0003 启用 systemd launcher 兜底（`deploy/dispatcher/` 仅在选中时创建）。
- **TDD:**
  1. 编排验收测试：60 秒自动触发、空队列、幂等命中、畸形文件、busy lease、新任务、advisory 恢复；前四类/无工作分支 child Agent Run 与 provider 增量均为 0（fail-on-call 正控后清零复测）。
  2. LLM 边界：Agent 只见 handle/别名；不挂载任务状态目录；core 目录只读；egress deny-all 为主。
  3. 重启测试；真实 provider 只在工作分支调用。
  4. 全绿后提交（ADR 0003 记录载体选择与证据）。
- **验收:** 零 provider 三重证据（计数器增量 0 + 无 child Run + 未走 scheduler.llm/agent）同时成立。

## T14 — 单一验收门与公开文档

- **complexity:** standard
- **provides:** `internal/verify/*.go`、`scripts/verify-all.sh`、`README.md`、`docs/{requirements,design,verification,problems}.md`、`knowledge/provenance.md`（Modify）
- **consumes:** T0~T13 全部产物
- **TDD:**
  1. 验证清单测试：64 个需求 ID 全部映射到可执行检查或显式 deferred 原因；孤儿需求/重复映射/缺失负向断言/云部署伪标完成 → 失败。
  2. `reprobe verify`：单元/契约/规则消融/Node/Docker E2E/编排/重启/脱敏/完整性/Gitleaks/仓库边界/生成物全量；输出机器可读摘要 + `docs/verification.md`；DEP-001~004 永远 DEFERRED。
  3. 公开文档只含精选内容，不复制私有审查历史；`problems.md` 只记录真实发生的问题（M1/L4/L5 等审查实录可入）。
  4. 干净 checkout `bash scripts/verify-all.sh` 全绿；独立终审后提交。
- **验收:** 单命令退出 0；公开仓库无私有材料；64 ID 全映射。
