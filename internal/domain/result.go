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
	SchemaVersion      string   `json:"schema_version"`
	TaskID             string   `json:"task_id"`
	RunID              string   `json:"run_id"`
	Verdict            Verdict  `json:"verdict"`
	ReasonCode         string   `json:"reason_code"`
	EvidenceRefs       []string `json:"evidence_refs"`
	KnowledgeRuleIDs   []string `json:"knowledge_rule_ids"`
	KnowledgeVersion   string   `json:"knowledge_version"`
	EvaluatorVersion   string   `json:"evaluator_version"`
	NormalizedTaskHash string   `json:"normalized_task_hash"`
	EvaluatedAt        string   `json:"evaluated_at"`
}

// Result is the deterministic knowledge decision before task metadata and
// artifact timestamps are bound into a RetestResult by the application layer.
// It intentionally contains no Prompt or advisory fields.
type Result struct {
	Verdict          Verdict  `json:"verdict"`
	ReasonCode       string   `json:"reason_code"`
	EvidenceRefs     []string `json:"evidence_refs"`
	KnowledgeRuleIDs []string `json:"knowledge_rule_ids"`
	KnowledgeVersion string   `json:"knowledge_version"`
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

// ValidateRetestResult checks the artifact contract. Only the evaluator
// decides which rule, reason code and verdict follow from the observations.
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

// ValidateResultBinding checks references across the three local artifacts.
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
