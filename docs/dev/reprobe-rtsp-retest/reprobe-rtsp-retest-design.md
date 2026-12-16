---
complexity: complex
feature: reprobe-rtsp-retest
status: approved
---

# Reprobe 设计基线（SDD 桥接文档）

> 本文是 SDD 工作流的桥接文档。**权威设计**是已批准的
> `docs/superpowers/specs/2026-12-15-rtsp-weak-credential-retest-design.md`
> （状态：已批准，2026-12-16；仓库 `github.com/WangSongsen/reprobe`，默认分支 `study`）。
> **权威实施计划**是 `docs/superpowers/plans/2026-12-16-reprobe-implementation-plan.md`（14 个任务）。
> 两者冲突时以 spec 为准；tasks.md 是计划 Task 3~14 的可调度转录，不引入新设计。

## 架构要点（实现时不可偏离）

- Go CLI 拥有：任务校验、确定性调度、证据/结果校验、规则求值、工件完整性、报告、单一验收入口。
- TypeScript OctoBus service 独占：凭据解析与目标网络（Digest-only DESCRIBE，3 组/6 往返/3s/20s）。
- 规则包：受限 JSON DSL + 通用解释器，`normalized_task_hash` 单一术语，`unusable_fields` 加载期拒绝。
- 工件：core-manifest 哈希 + probe-complete/completion 两级标记 + probe lease（有效 marker 自动回收）。
- 边界：任务状态目录不挂载给 LLM；egress deny-all 是主控制；凭据隔离只是纵深。
- 发布边界：`docs/exam/`、`docs/superpowers/` 私有，只发布 Task 14 精选文档。

## 审查结论纳入的约束

- **H1**（scheduler 真实定时触发未验证）：Task 13 前必须对固定 agent-compose 版本完成真实 60 秒触发 + 真实 sandbox 复测，否则 ADR 0003 启用 launcher 兜底。
- **H2**（镜像 digest 未锁定）：Task 11/12 维持 `--require-images` 硬阻塞，禁止用浮动 tag 兜底。
- **M3**：`scripts/test-verify-toolchain.sh` 补 SDK 许可决策句删除 + integrity 突变两条负向用例。
- **M4**：自 Task 3 起，`make test` 必须包含 `go test ./...` 与 npm workspace 测试。
- **L1**：`scripts/verify-repo-boundary.sh` 的 tasks 样本路径改为 `tasks/inbox|processing|done|failed`。
- **M1**（延后）：分支/origin 硬编码在合并到 `study` 前参数化，本阶段不动。
- **L5**：直接调用 `go` 前需 `export GOTOOLCHAIN=local`，Makefile/gate 已禁用自动下载。
