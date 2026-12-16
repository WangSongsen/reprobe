---
feature: reprobe-rtsp-retest
updated_at: 2026-12-16T22:00:00+08:00
current_phase: partial-execution-reported
mode: execution=batch, planning=skip, complexity=complex
---

# 执行状态记录（跨会话恢复用）

> 本轮为协调器授权的「B 变体」执行：仅实施可全绿推进的切片，其余标记 blocked。
> 任务状态以 git 提交为准；本文件只记录调度结论与解除条件。

## 已完成（含 GREEN 证据）

| 切片 | 提交 | 状态 | 评审 |
|------|------|------|------|
| 桥接文档 | c6bc4bb | docs/dev 三文件入库 | 不适用 |
| T0（L1+M3） | f20c8dd（codex） | 边界脚本路径 inbox/processing/done/failed + SDK 两条负向用例 | codex 会话评审 |
| T3（proto/buf/gen） | 5f5c3a9 + 103df28（codex） | proto/契约测试/gen/go/gen/ts 入库 | codex 会话评审 |
| T4（domain） | 174426c（codex） | internal/domain 入库 | codex 会话评审 |
| T8-pure | 53dc20f + f2162ea | policy/config/concurrency 纯逻辑层，137/137 测试 + tsc 0 | combined verifier 2 轮（第 1 轮 1 Important 修复后通过）|
| T9-pure | 04e71b5 + 0f139a0 | RTSP 协议层 parser/digest/sdp/client，237/237 测试 + tsc 0 | combined verifier 2 轮（第 1 轮 1 Important 修复后通过）|

## Blocked / 未实施（原因 + 解除条件）

| 项 | 原因 | 解除条件 |
|----|------|---------|
| T8 service.ts（RPC 方法签名绑定） | 协调器授权边界（原判 gen/ts 缺失；实际 gen/ts 已由 codex 提交 5f5c3a9，条件已满足但边界未更新） | 新一轮授权，或由 codex 会话继续 |
| T9 probe.ts（三尝试编排 + EvidenceBundle 组装） | 同上（依赖 gen/ts 类型绑定，gen/ts 现已可用） | 同上 |
| T3 buf 生成步骤（本 executor 环境） | 本机 buf CLI 1.76.0 缺失（锁定 SHA e911a56b...），无外网无法下载；gitleaks 8.24.2 同样缺失（锁定 SHA c75ea6f5...） | 提供官方二进制入 PATH 或恢复网络；注意 codex 已产出 gen 文件，buf 仅在需要重新生成/校验时必需 |
| T5（evaluator + rules 知识包） | codex 会话进行中（internal/evaluator/*、knowledge/* 已 staged 未提交） | codex 提交后评审 |
| T6/T7/T10（artifacts/dispatcher/CLI） | 依赖 gen/go 与 domain，属 codex 会话 Go 侧序列 | codex 会话推进 |
| T11（Docker E2E 靶场） | H2 硬阻塞：MediaMTX/OctoBus 镜像 digest 未锁定（registry 不可达），verify-toolchain.sh `--require-images` 维持 exit 1 | 网络恢复后按 ADR 0002 流程锁定 digest |
| T12（OctoBus 部署集成） | 部分依赖 T8 service.ts；容器镜像 digest 属 H2，验收需标记 deferred | H2 解除 + service.ts 完成 |
| T13（agent-compose 编排） | H1 硬前置：真实 60 秒 wall-clock scheduler 触发未验证；失败则按 ADR 0003 启用 launcher 兜底 | H1 复测执行（含真实 provider 验证，无外网需专门环境） |
| T14（单一验收门 + 公开文档） | 依赖 T0~T13 全部产物 | 所有上游任务完成后 |

## 评审加固建议留档（不阻塞，后续迭代处理）

- T8-pure M-NEW-1~4：IPv4-compatible `::/96` 未纳入内嵌提取、NAT64 本地前缀注释、`255.255.255.255` 广播地址分类、2 个测试条目（NAT64 公网正例、废弃 translated 形式记录用例）
- T9-pure N-1/N-2：header cap 边界 accept 侧测试缺口、部分终止符分裂的保守误拒窗口

## 环境备忘

- 锁定的 go 二进制（SHA 95649cb1...）= 工具链模块缓存 `/Users/wangsongsen/gopath/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.12.darwin-arm64/bin/go`（PATH 漂移时加前缀）
- buf CLI 与 gitleaks 二进制在本机缺失；node v24.14.0 SHA 匹配；.reprobe 归档在位
- 工作树与 codex 会话共享 index：提交必须用 pathspec（`git commit --only <files>`），禁止 `git add -A`/`git commit -a`
- `git pull --rebase` 因共享 index 有他人 staged 改动而不可用（无外网 + dirty index），按协调器指示跳过并记录
