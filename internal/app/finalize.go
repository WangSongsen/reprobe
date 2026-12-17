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

// RunFinalize re-verifies the core, assembles the report and the audit
// manifest, and seals the run with the completion marker. It fails closed on
// any integrity violation (design §5.3).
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
		return nil // already finalized: verified above, idempotent
	case artifacts.ActionResume:
	default:
		return fmt.Errorf("run %s is not probe-complete", run.ID())
	}
	// The machine readable report is persisted alongside report.md so the
	// acceptance gate can inspect the report without re-deriving it.
	return run.Finalize(artifacts.FinalizeOptions{
		Report:     rep.Markdown(),
		ReportJSON: reportJSON,
		Audit:      audit,
	})
}

// auditManifest is the local component/hash record; OctoBus log references
// are attached by the host-side audit step (design §11.3).
type auditManifest struct {
	SchemaVersion       string   `json:"schema_version"`
	RunID               string   `json:"run_id"`
	TaskID              string   `json:"task_id"`
	KnowledgeVersion    string   `json:"knowledge_version"`
	EvaluatorVersion    string   `json:"evaluator_version"`
	ReportSchemaVersion string   `json:"report_schema_version"`
	AssembledAt         string   `json:"assembled_at"`
	LogRefs             []logRef `json:"log_refs"`
}

type logRef struct {
	Source   string `json:"source"`
	LineHash string `json:"line_hash"`
}
