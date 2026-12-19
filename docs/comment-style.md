# 注释规范

项目注释统一使用中文（2026-12-19 用户决策：内部可读性优先；与
"对标 GitHub 高星项目英文注释"的惯例冲突已由用户拍板）。

## 术语保留英文

以下领域术语在中文注释中**保留英文原文**（与代码标识符一致，
避免翻译漂移），首次出现可加中文说明：

- 状态机：lease, claim, finalize, inbox / processing / done / failed
- 证据链：evidence, probe, probe-complete, completion, fingerprint,
  digest, verdict, advisory, core, manifest, report
- 平台：dispatcher, scheduler, sandbox, capset, token, gateway,
  agent, run, task
- 语义：idempotent（幂等）, fail closed, allowlist, gate, budget,
  attempt, outcome, error_class, reason_code, stale, ownerless

## 不翻译的内容

- 代码标识符、函数名、类型名、变量名
- 错误消息字符串（运行时输出，保持英文）
- 测试名、proto 字段名、枚举值名
- gen/ 生成代码（由 proto 注释生成，proto 已中文，勿手改 gen/）

## 写作约定

- 注释解释"为什么"与契约，不重复代码字面意思
- 中文句子中夹英文术语不加引号（如"lease 是 fail closed 的"）
- 行内注释 `//` 前空一格，句末可省略句号
