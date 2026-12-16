---
complexity: complex
feature: reprobe-rtsp-retest
status: approved
---

# Reprobe 需求基线（SDD 桥接文档）

> 本文是 SDD 工作流的桥接文档。**权威需求基线**是已批准的
> `docs/exam/03-extracted-requirements.md`（64 条 ID：FR-001~020、DK-001~008、
> SAF-001~004、NFR-001~011、DOC-001~007、REPO-001~003、DEL-001、NEG-001~006、
> DEP-001~004）。两者冲突时以 03 为准。

## 核心需求簇（实现阶段的验收口径）

- **FR-013/019**：跨语言 RPC 契约单一事实源；EvidenceBundle attempt 字段口径（sdp_valid/error_class/latency_ms、连接复用）。
- **FR-014/015/016**：服务侧策略拒绝双通道（RPC `PermissionDenied` + 本地 `failure.json` + 目标零请求）；run ID 由 CLI 生成；任务严格 schema 校验。
- **FR-017/018**：模型请求字段白名单（trigger 只含 handle/别名；advisory 只含脱敏证据白名单）；advisory evidence_refs ⊆ 本 run evidence IDs。
- **FR-020**：确定性 dispatcher 先行（FIFO、原子领取、probe lease、有效 marker 自动回收、no-op 零模型调用）。
- **DK-001~008**：机器可读规则 DSL + 通用解释器；规则必填 known_false_positives/known_false_negatives/bypass_notes/unusable_fields；RTSP-AUTH-006 derived-synthetic 诚实标注。
- **SAF-001~004**：allowlist/DNS pinning；credential-target 绑定；Digest-only 只读；3 组/6 往返/3s/20s/并发 1（dispatcher lease + service 非阻塞 `ResourceExhausted`）。
- **NFR-007/010/011**：两级幂等标记（probe-complete/completion）；tampered fail-closed；HMAC-SHA-256 指纹。
- **NFR-003/004/005**：重启恢复；控制面不暴露公网；OctoBus 仅内网。

## 当前进度与阻塞（来自审查报告）

- Task 1（仓库身份与安全边界）已完成并通过审查。
- Task 2（工具链与上游契约）已完成，两处网络依赖阻塞已记录、fail-safe 维持：
  - **H1**：scheduler 60 秒真实 wall-clock 触发未验证 → Task 13 硬前置（复测或启用 launcher 兜底，落 ADR 0003）。
  - **H2**：MediaMTX/OctoBus 镜像 digest 因 registry 不可达未锁定 → Task 11/12 硬阻塞，网络恢复后按 ADR 0002 流程补锁。
- 随行修正（本次执行必须完成）：M3（SDK 许可决策句负向回归）、L1（边界脚本 tasks 路径命名对齐 inbox/processing/done）、M4（Task 3 起 `make test` 并入 go/npm 测试）。
