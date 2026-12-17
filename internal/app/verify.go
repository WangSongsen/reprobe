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
// the per-run slice of the single acceptance entrypoint.
func RunVerifyRun(ctx context.Context, env Env, runID string) error {
	if !handleRe.MatchString(runID) || runID == "." || runID == ".." {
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
	if err := domain.ValidateResultBinding(result, task, bundle); err != nil {
		return err
	}
	if _, err := report.Build(task, bundle, result, rules, nil, "", env.EvaluatorVersion); err != nil {
		return err
	}
	out, err := json.Marshal(map[string]string{"status": "ok", "run_id": runID})
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}
