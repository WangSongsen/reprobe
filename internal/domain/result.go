package domain

import (
	"errors"
	"regexp"
	"strings"
)

type Verdict string

const (
	Confirmed    Verdict = "confirmed"
	Fixed        Verdict = "fixed"
	Unauthorized Verdict = "unauthorized"
	Inconclusive Verdict = "inconclusive"
)

type RetestResult struct {
	SchemaVersion      string   `json:"schema_version"`       // result schema 版本（"reprobe.result.v1"）
	TaskID             string   `json:"task_id"`              // 关联任务 ID
	RunID              string   `json:"run_id"`               // 本次复测 run 的标识
	Verdict            Verdict  `json:"verdict"`              // 确定性判定（confirmed / fixed / unauthorized / inconclusive）
	ReasonCode         string   `json:"reason_code"`          // 判定原因码（机器可读）
	EvidenceRefs       []string `json:"evidence_refs"`        // 判定所引用的 evidence/attempt ID
	KnowledgeRuleIDs   []string `json:"knowledge_rule_ids"`   // 命中的知识规则 ID
	KnowledgeVersion   string   `json:"knowledge_version"`    // 知识包版本
	EvaluatorVersion   string   `json:"evaluator_version"`    // 评估器版本
	NormalizedTaskHash string   `json:"normalized_task_hash"` // 规范化 task 的 SHA-256 哈希（sha256:<hex>）
	EvaluatedAt        string   `json:"evaluated_at"`         // 判定时间戳
}

// Result 是在应用层把 task 元数据和 artifact 时间戳绑定进
// RetestResult 之前的确定性知识决策。它有意不包含任何 Prompt
// 或 advisory 字段。
type Result struct {
	Verdict          Verdict  `json:"verdict"`            // 确定性判定
	ReasonCode       string   `json:"reason_code"`        // 判定原因码
	EvidenceRefs     []string `json:"evidence_refs"`      // 判定所引用的 evidence/attempt ID
	KnowledgeRuleIDs []string `json:"knowledge_rule_ids"` // 命中的知识规则 ID
	KnowledgeVersion string   `json:"knowledge_version"`  // 知识包版本
}

var (
	reasonCode       = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	errInvalidResult = errors.New("invalid retest result")
)

func ParseRetestResult(raw []byte) (RetestResult, error) {
	var result RetestResult
	if !strictJSON(raw, &result) || ValidateRetestResult(result) != nil {
		return RetestResult{}, errInvalidResult
	}
	return result, nil
}

// ValidateRetestResult 检查 artifact 契约。只有评估器决定从观察结果
// 推导出哪条规则、哪个 reason code 和 verdict。
func ValidateRetestResult(r RetestResult) error {
	switch r.Verdict {
	case Confirmed, Fixed, Unauthorized, Inconclusive:
	default:
		return errInvalidResult
	}
	hash, ok := strings.CutPrefix(r.NormalizedTaskHash, "sha256:")
	if !ok || !digestHex.MatchString(hash) || r.SchemaVersion != "reprobe.result.v1" ||
		!identifier.MatchString(r.TaskID) || !identifier.MatchString(r.RunID) ||
		!reasonCode.MatchString(r.ReasonCode) || !uniqueIDs(r.EvidenceRefs) || !uniqueIDs(r.KnowledgeRuleIDs) ||
		!identifier.MatchString(r.KnowledgeVersion) || !identifier.MatchString(r.EvaluatorVersion) ||
		canonicalTime(r.EvaluatedAt) == "" {
		return errInvalidResult
	}
	return nil
}

func uniqueIDs(ids []string) bool {
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !identifier.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return len(ids) != 0
}

// ValidateResultBinding 检查三个本地 artifact 之间的引用关系。
func ValidateResultBinding(r RetestResult, task RetestTask, b EvidenceBundle) error {
	_, hash, err := NormalizeTask(task)
	if err != nil || ValidateRetestResult(r) != nil || ValidateEvidenceBundle(b, r.RunID) != nil ||
		r.TaskID != task.TaskID || r.NormalizedTaskHash != hash {
		return errInvalidResult
	}
	ids := map[string]bool{b.EvidenceID: true}
	for _, a := range b.Attempts {
		ids[a.ID] = true
	}
	for _, id := range r.EvidenceRefs {
		if !ids[id] {
			return errInvalidResult
		}
	}
	return nil
}
