package app

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/report"
)

// RunFinalize 重新校验 core，组装 report 与 audit manifest，并用
// completion 标记将 run 封存。任何完整性违规都会 fail closed（设计 §5.3）。
func RunFinalize(ctx context.Context, env Env, runID, alias string) error {
	if !domain.ValidIdentifier(runID) {
		return fmt.Errorf("invalid run id %q", runID)
	}
	rules, err := env.Rules()
	if err != nil {
		return err
	}
	store, err := env.Store()
	if err != nil {
		return err
	}
	taskRaw, evidenceRaw, resultRaw, err := store.Core(runID)
	if err != nil {
		return err
	}
	task, err := domain.ParseRetestTask(taskRaw)
	if err != nil {
		return err
	}
	bundle, err := domain.ParseEvidenceBundle(evidenceRaw, runID)
	if err != nil {
		return err
	}
	result, err := domain.ParseRetestResult(resultRaw)
	if err != nil {
		return err
	}
	var advisory *report.Advisory
	advisoryRaw, err := store.Advisory(runID)
	if err != nil {
		return err
	}
	if advisoryRaw != nil {
		var input advisoryInput
		if err := json.Unmarshal(advisoryRaw, &input); err != nil {
			return fmt.Errorf("staged advisory unreadable: %w", err)
		}
		advisory = &report.Advisory{Summary: input.Summary, EvidenceRefs: input.EvidenceRefs}
	}
	rep, err := report.Build(task, bundle, result, rules, advisory, alias, env.EvaluatorVersion)
	if err != nil {
		return err
	}
	reportJSON, err := rep.JSON()
	if err != nil {
		return err
	}
	audit, err := json.Marshal(auditManifest{
		SchemaVersion:       "reprobe.audit-manifest.v1",
		RunID:               runID,
		TaskID:              task.TaskID,
		KnowledgeVersion:    rules.KnowledgeVersion(),
		EvaluatorVersion:    env.EvaluatorVersion,
		ReportSchemaVersion: report.SchemaVersion,
		AssembledAt:         time.Now().UTC().Format(time.RFC3339Nano),
		LogRefs:             []logRef{},
	})
	if err != nil {
		return err
	}
	_, hash, err := domain.NormalizeTask(task)
	if err != nil {
		return err
	}
	run, action, err := store.Begin(task.TaskID, hash, rules.KnowledgeVersion())
	if err != nil {
		return err
	}
	switch action {
	case artifacts.ActionReuse:
		return nil // 已 finalize：上方已验证，幂等
	case artifacts.ActionResume:
	default:
		return fmt.Errorf("run %s is not probe-complete", run.ID())
	}
	// 机器可读的 report 与 report.md 一并持久化，以便验收 gate 无需
	// 重新推导即可检查 report。
	return run.Finalize(artifacts.FinalizeOptions{
		Report:     rep.Markdown(),
		ReportJSON: reportJSON,
		Audit:      audit,
	})
}

// auditManifest 是本地的组件/哈希记录；OctoBus 日志引用由宿主机侧
// 的 audit 步骤附加（设计 §11.3）。
type auditManifest struct {
	SchemaVersion       string   `json:"schema_version"`        // audit manifest schema 版本（"reprobe.audit-manifest.v1"）
	RunID               string   `json:"run_id"`                // 关联 run id
	TaskID              string   `json:"task_id"`               // 关联 task id
	KnowledgeVersion    string   `json:"knowledge_version"`     // 知识包版本
	EvaluatorVersion    string   `json:"evaluator_version"`     // 评估器版本
	ReportSchemaVersion string   `json:"report_schema_version"` // report schema 版本
	AssembledAt         string   `json:"assembled_at"`          // 组装时间戳
	LogRefs             []logRef `json:"log_refs"`              // 宿主机侧附加的日志引用（按行哈希）
}

type logRef struct {
	Source   string `json:"source"`    // 日志来源（如 octobus）
	LineHash string `json:"line_hash"` // 单行日志的 SHA-256 哈希
}
