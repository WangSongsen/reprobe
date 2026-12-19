package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/domain"
)

// Advisory schema 常量（设计 §5.4）：模型输出只能引用 evidence
// 并附加自由文本，除此之外别无其他。
const (
	advisorySchemaVersion = "reprobe.advisory.v1"
	maxAdvisoryBytes      = 64 << 10
	maxSummaryRunes       = 8192
)

// advisoryInput 是 LLM 输出的严格线上契约。未知字段——verdict、
// reason_code、run id、目标等任何内容——都会被严格解码器拒绝。
type advisoryInput struct {
	SchemaVersion string   `json:"schema_version"`          // advisory schema 版本（"reprobe.advisory.v1"）
	EvidenceRefs  []string `json:"evidence_refs,omitempty"` // 模型引用的 evidence/attempt ID（可为空）
	Summary       string   `json:"summary"`                 // 模型生成的自由文本摘要
}

// RunAdvisorySubmit 按 advisory 契约校验模型输出，并为该 run 暂存它。
// 确定性字段在构造上即不可达：它们不属于 schema。
func RunAdvisorySubmit(env Env, runID string, raw []byte) error {
	if !domain.ValidIdentifier(runID) {
		return fmt.Errorf("invalid run id %q", runID)
	}
	if len(raw) > maxAdvisoryBytes {
		return fmt.Errorf("advisory exceeds %d bytes", maxAdvisoryBytes)
	}
	var input advisoryInput
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		return fmt.Errorf("advisory schema: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return fmt.Errorf("advisory schema: %w", err)
	}
	if input.SchemaVersion != advisorySchemaVersion {
		return fmt.Errorf("advisory schema version mismatch")
	}
	if !utf8.ValidString(input.Summary) || len([]rune(input.Summary)) > maxSummaryRunes ||
		strings.TrimSpace(input.Summary) == "" {
		return fmt.Errorf("advisory summary invalid")
	}
	for _, ref := range input.EvidenceRefs {
		if !domain.ValidIdentifier(ref) {
			return fmt.Errorf("advisory evidence ref %q invalid", ref)
		}
	}

	store, err := env.Store()
	if err != nil {
		return err
	}
	taskRaw, evidenceRaw, _, err := store.Core(runID)
	if err != nil {
		return err
	}
	bundle, err := domain.ParseEvidenceBundle(evidenceRaw, runID)
	if err != nil {
		return err
	}
	ids := map[string]bool{bundle.EvidenceID: true}
	for _, a := range bundle.Attempts {
		ids[a.ID] = true
	}
	for _, ref := range input.EvidenceRefs {
		if !ids[ref] {
			return fmt.Errorf("advisory references unknown evidence %q", ref)
		}
	}
	task, err := domain.ParseRetestTask(taskRaw)
	if err != nil {
		return err
	}
	_, hash, err := domain.NormalizeTask(task)
	if err != nil {
		return err
	}
	rules, err := env.Rules()
	if err != nil {
		return err
	}
	run, action, err := store.Begin(task.TaskID, hash, rules.KnowledgeVersion())
	if err != nil {
		return err
	}
	if action == artifacts.ActionReuse {
		return fmt.Errorf("run %s is already completed", run.ID())
	}
	return run.StageAdvisory(raw)
}

// ensureEOF 拒绝第一个 JSON 值之后的尾随垃圾数据。
func ensureEOF(dec *json.Decoder) error {
	if dec.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}
