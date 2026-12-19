package evaluator

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/WangSongsen/reprobe/internal/domain"
)

var errEvaluation = errors.New("knowledge evaluation failed closed")

type factValue struct {
	present bool // fact 是否存在于证据快照：每个 attempt 的六个 fact 恒生成
	value   any  // fact 值；attempt 中该字段缺席时为 nil（exists 语义依赖它）
}

// Evaluate 将第一条匹配的声明式规则应用到已校验的 evidence 上。
func Evaluate(rules *RuleSet, evidence domain.EvidenceBundle) (domain.Result, error) {
	if rules == nil || len(rules.rules) == 0 || rules.knowledgeVersion == "" ||
		domain.ValidateEvidenceBundle(evidence, evidence.RunID) != nil {
		return domain.Result{}, fmt.Errorf("%w: nil, empty or versionless rule set", errEvaluation)
	}
	facts := evidenceFacts(evidence)
	var fallback *rule
	for i := range rules.rules {
		item := &rules.rules[i]
		if item.defaultRule {
			fallback = item
			continue
		}
		if evaluateCondition(item.when, facts) {
			return decision(*item, rules.knowledgeVersion, evidence), nil
		}
	}
	if fallback == nil {
		return domain.Result{}, fmt.Errorf("%w: no matching rule or fallback", errEvaluation)
	}
	return decision(*fallback, rules.knowledgeVersion, evidence), nil
}

func decision(item rule, knowledgeVersion string, evidence domain.EvidenceBundle) domain.Result {
	refs := make([]string, 0, len(evidence.Attempts))
	if item.evidence.mode == "all_available" {
		for _, attempt := range evidence.Attempts {
			refs = append(refs, attempt.ID)
		}
	} else {
		for _, want := range item.evidence.kinds {
			for _, attempt := range evidence.Attempts {
				if attempt.Kind == want {
					refs = append(refs, attempt.ID)
					break
				}
			}
		}
	}
	return domain.Result{
		Verdict: item.verdict, ReasonCode: item.reasonCode, EvidenceRefs: refs,
		KnowledgeRuleIDs: []string{item.id}, KnowledgeVersion: knowledgeVersion,
	}
}

func evidenceFacts(evidence domain.EvidenceBundle) map[string]factValue {
	result := make(map[string]factValue, len(evidence.Attempts)*6)
	for _, attempt := range evidence.Attempts {
		prefix := "attempt." + string(attempt.Kind) + "."
		result[prefix+"outcome"] = factValue{present: true, value: string(attempt.Outcome)}
		result[prefix+"auth_scheme"] = optionalString(attempt.AuthScheme)
		result[prefix+"rtsp_status"] = optionalInteger(attempt.RTSPStatus)
		result[prefix+"sdp_valid"] = optionalBool(attempt.SDPValid)
		result[prefix+"error_class"] = optionalString(attempt.ErrorClass)
		result[prefix+"realm_fingerprint"] = optionalString(attempt.RealmFingerprint)
	}
	return result
}

func optionalString[T ~string](value *T) factValue {
	if value == nil {
		return factValue{present: true}
	}
	return factValue{present: true, value: string(*value)}
}

func optionalInteger(value *uint32) factValue {
	if value == nil {
		return factValue{present: true}
	}
	return factValue{present: true, value: int64(*value)}
}

func optionalBool(value *bool) factValue {
	if value == nil {
		return factValue{present: true}
	}
	return factValue{present: true, value: *value}
}

func evaluateCondition(c *condition, facts map[string]factValue) bool {
	if c == nil {
		return false
	}
	switch c.op {
	case "all":
		for _, child := range c.children {
			if !evaluateCondition(child, facts) {
				return false
			}
		}
		return true
	case "any":
		for _, child := range c.children {
			if evaluateCondition(child, facts) {
				return true
			}
		}
		return false
	case "eq":
		actual := facts[c.path]
		if !actual.present {
			return false
		}
		want := c.want
		if number, ok := want.(json.Number); ok {
			integer, err := number.Int64()
			return err == nil && reflect.DeepEqual(actual.value, integer)
		}
		return reflect.DeepEqual(actual.value, want)
	case "exists":
		actual := facts[c.path]
		return actual.present && actual.value != nil
	case "all_equal":
		var first any
		for i, path := range c.paths {
			actual := facts[path]
			if !actual.present || actual.value == nil {
				return false
			}
			if i == 0 {
				first = actual.value
			} else if !reflect.DeepEqual(first, actual.value) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
