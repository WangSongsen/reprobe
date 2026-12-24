// Command reprobe-demo replays a fixed synthetic evidence fixture offline.
package main

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/evaluator"
	"github.com/WangSongsen/reprobe/internal/report"
)

const (
	fixtureRunID = "run-01"
	// Version recorded by the current Reprobe CLI.
	evaluatorVersion = "0.1.0"
	syntheticNotice  = "合成数据，仅用于本地演示；没有设备访问或真实采样。"
)

func main() {
	if err := run(os.DirFS("."), "", os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(repo fs.FS, outputParent string, stdout io.Writer) error {
	taskRaw, err := fs.ReadFile(repo, "tests/fixtures/domain/task.json")
	if err != nil {
		return fmt.Errorf("read synthetic task: %w", err)
	}
	task, err := domain.ParseRetestTask(taskRaw)
	if err != nil {
		return fmt.Errorf("validate synthetic task: %w", err)
	}
	evidenceRaw, err := fs.ReadFile(repo, "tests/fixtures/domain/evidence.json")
	if err != nil {
		return fmt.Errorf("read synthetic evidence: %w", err)
	}
	evidence, err := domain.ParseEvidenceBundle(evidenceRaw, fixtureRunID)
	if err != nil {
		return fmt.Errorf("validate synthetic evidence: %w", err)
	}
	rulesRaw, err := fs.ReadFile(repo, "knowledge/rules.json")
	if err != nil {
		return fmt.Errorf("read rules: %w", err)
	}
	rules, err := evaluator.LoadRuleSet(rulesRaw)
	if err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	decision, err := evaluator.Evaluate(rules, evidence)
	if err != nil {
		return fmt.Errorf("evaluate synthetic evidence: %w", err)
	}
	_, taskHash, err := domain.NormalizeTask(task)
	if err != nil {
		return fmt.Errorf("normalize synthetic task: %w", err)
	}
	result := domain.RetestResult{
		SchemaVersion: "reprobe.result.v1", TaskID: task.TaskID, RunID: fixtureRunID,
		Verdict: decision.Verdict, ReasonCode: decision.ReasonCode, EvidenceRefs: decision.EvidenceRefs,
		KnowledgeRuleIDs: decision.KnowledgeRuleIDs, KnowledgeVersion: decision.KnowledgeVersion,
		EvaluatorVersion: evaluatorVersion, NormalizedTaskHash: taskHash,
		EvaluatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := domain.ValidateResultBinding(result, task, evidence); err != nil {
		return fmt.Errorf("validate synthetic result binding: %w", err)
	}
	demo, err := report.Build(task, evidence, result, rules, nil, "synthetic-demo", evaluatorVersion)
	if err != nil {
		return fmt.Errorf("build demo report: %w", err)
	}
	demo.Limitations = append([]string{syntheticNotice}, demo.Limitations...)
	raw, err := demo.JSON()
	if err != nil {
		return fmt.Errorf("serialize demo report: %w", err)
	}

	dir, err := os.MkdirTemp(outputParent, "reprobe-demo-")
	if err != nil {
		return fmt.Errorf("create demo output directory: %w", err)
	}
	markdown := append([]byte("> "+syntheticNotice+"\n\n"), demo.Markdown()...)
	if err := os.WriteFile(filepath.Join(dir, "report.md"), markdown, 0600); err != nil {
		return fmt.Errorf("write demo Markdown: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), raw, 0600); err != nil {
		return fmt.Errorf("write demo JSON: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, dir); err != nil {
		return fmt.Errorf("print demo output directory: %w", err)
	}
	return nil
}
