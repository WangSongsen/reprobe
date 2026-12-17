package app

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/report"
)

// RunVerifyRun re-checks one completed run end to end: integrity, schema
// versions, cross-artifact bindings, evidence references and rule ids. It is
// the per-run slice of the single acceptance entrypoint. The machine readable
// outcome is returned to the caller; the command layer owns the printing.
func RunVerifyRun(ctx context.Context, env Env, runID string) ([]byte, error) {
	if !domain.ValidIdentifier(runID) {
		return nil, fmt.Errorf("invalid run id %q", runID)
	}
	rules, err := env.Rules()
	if err != nil {
		return nil, err
	}
	store, err := env.Store()
	if err != nil {
		return nil, err
	}
	taskRaw, evidenceRaw, resultRaw, err := store.Core(runID)
	if err != nil {
		return nil, err
	}
	task, err := domain.ParseRetestTask(taskRaw)
	if err != nil {
		return nil, err
	}
	bundle, err := domain.ParseEvidenceBundle(evidenceRaw, runID)
	if err != nil {
		return nil, err
	}
	result, err := domain.ParseRetestResult(resultRaw)
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateResultBinding(result, task, bundle); err != nil {
		return nil, err
	}
	if _, err := report.Build(task, bundle, result, rules, nil, "", env.EvaluatorVersion); err != nil {
		return nil, err
	}
	out, err := json.Marshal(map[string]string{"status": "ok", "run_id": runID})
	if err != nil {
		return nil, err
	}
	return out, nil
}
