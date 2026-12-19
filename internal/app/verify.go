package app

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/report"
)

// RunVerifyRun 对一个已完成的 run 进行端到端复查：完整性、schema
// 版本、跨 artifact 绑定、evidence 引用与规则 id。它是单一验收入口中
// 按 run 划分的切片。机器可读的 outcome 返回给调用方；打印由命令层负责。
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
