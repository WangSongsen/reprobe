package evaluator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/knowledge"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	maxRuleSetBytes = 256 << 10
	maxJSONDepth    = 64

	// unusableLatencyPath 和 unusableNetworkTTLPath 是 rules schema 强制要求
	// 每个 unusable_fields 列表都必须包含的遥测路径（minItems: 2）。
	unusableLatencyPath    = "attempt.*.latency_ms"
	unusableNetworkTTLPath = "network.ttl"
)

var (
	errInvalidRuleSet = errors.New("invalid rule set")
	ruleIDPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9-]{0,63}$`)
	reasonPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	versionPattern    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

// RuleSet 是一份不可变、已校验且可执行的知识快照。
type RuleSet struct {
	schemaVersion    string // rules schema 版本（"reprobe.rules.v1"）
	knowledgeVersion string // 知识包版本（idempotency key 的一部分）
	rules            []rule // 按 sequence 排序的规则列表
}

type rule struct {
	id             string              // 规则唯一 ID（大写开头）
	sequence       int                 // 判定顺序（越小越先匹配）
	defaultRule    bool                // 是否为 fallback 默认规则
	when           *condition          // 匹配条件（默认规则为 nil）
	verdict        domain.Verdict      // 命中后给出的判定
	reasonCode     string              // 命中后给出的原因码
	evidence       evidenceRequirement // 判定所需引用的 evidence 种类
	source         source              // 规则来源元数据
	scope          []string            // 适用范围
	knownFP        []string            // 已知误报说明
	knownFN        []string            // 已知漏报说明
	bypassNotes    []string            // 绕过注意说明
	unusableFields []unusableField     // 判定中禁止引用的遥测字段（含原因）
}

type condition struct {
	op       string       // 操作符（all / any / eq / exists / all_equal）
	children []*condition // 子条件（all / any 时使用）
	path     string       // fact 路径（eq / exists 时使用）
	want     any          // 期望值（eq 时使用）
	paths    []string     // fact 路径列表（all_equal 时使用）
}

type evidenceRequirement struct {
	mode  string               // 引用模式（required_kinds / all_available）
	kinds []domain.AttemptKind // 要求引用的 attempt 类别（required_kinds 时使用）
}

type source struct {
	typeName  string // 来源类别（derived_practice / derived_synthetic / local_experiment / public_reference）
	ref       string // 来源引用（文档或链接）
	synthetic bool   // 是否标记为合成数据
}

type unusableField struct {
	path   string // 不可用的遥测路径
	reason string // 不可用原因
}

type ruleSetWire struct {
	SchemaVersion    string     `json:"schema_version"`    // rules schema 版本（"reprobe.rules.v1"）
	KnowledgeVersion string     `json:"knowledge_version"` // 知识包版本
	Rules            []ruleWire `json:"rules"`             // 规则列表
}

type ruleWire struct {
	ID                  string              `json:"id"`                    // 规则唯一 ID
	Sequence            int                 `json:"sequence"`              // 判定顺序
	Default             bool                `json:"default,omitempty"`     // 是否为默认规则
	When                json.RawMessage     `json:"when,omitempty"`        // 匹配条件（JSON 原文，默认规则为 nil）
	Verdict             domain.Verdict      `json:"verdict"`               // 命中后给出的判定
	ReasonCode          string              `json:"reason_code"`           // 命中后给出的原因码
	Evidence            evidenceWire        `json:"evidence"`              // evidence 引用要求
	Source              sourceWire          `json:"source"`                // 来源元数据
	Scope               []string            `json:"scope"`                 // 适用范围
	KnownFalsePositives []string            `json:"known_false_positives"` // 已知误报说明
	KnownFalseNegatives []string            `json:"known_false_negatives"` // 已知漏报说明
	BypassNotes         []string            `json:"bypass_notes"`          // 绕过注意说明
	UnusableFields      []unusableFieldWire `json:"unusable_fields"`       // 不可用的遥测字段
}

type evidenceWire struct {
	Mode  string               `json:"mode"`            // 引用模式（required_kinds / all_available）
	Kinds []domain.AttemptKind `json:"kinds,omitempty"` // 要求引用的 attempt 类别
}

type sourceWire struct {
	Type      string `json:"type"`                // 来源类别
	Ref       string `json:"ref"`                 // 来源引用
	Synthetic *bool  `json:"synthetic,omitempty"` // 是否合成（仅 derived_synthetic 允许 true）
}

type unusableFieldWire struct {
	Path   string `json:"path"`   // 不可用的遥测路径
	Reason string `json:"reason"` // 不可用原因
}

type factKind uint8

const (
	factString factKind = iota
	factBool
	factInteger
)

type factSpec struct {
	kind     factKind        // fact 值类型
	nullable bool            // 是否允许 null
	enum     map[string]bool // 允许的取值集合（nil 表示不限）
}

var factSpecs = buildFactSpecs()

const ruleSchemaURL = "https://reprobe.local/schemas/rules.schema.json"

var compiledRuleSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(knowledge.RulesSchema()))
	if err != nil {
		return nil, err
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(ruleSchemaURL, document); err != nil {
		return nil, err
	}
	return compiler.Compile(ruleSchemaURL)
})

func buildFactSpecs() map[string]factSpec {
	result := make(map[string]factSpec)
	kinds := []domain.AttemptKind{domain.Anonymous, domain.HistoricalCredential, domain.NegativeControl}
	outcomes := values("accepted", "rejected", "timeout", "connection_error", "protocol_error", "unsupported_auth")
	auth := values("digest", "basic", "other")
	errors := values(
		"deadline_exceeded", "total_budget_exhausted", "dns_failure", "connection_refused", "connection_reset", "io_error",
		"malformed_rtsp", "invalid_sdp", "unexpected_status", "challenge_mismatch", "unsupported_auth_scheme",
	)
	for _, attemptKind := range kinds {
		prefix := "attempt." + string(attemptKind) + "."
		result[prefix+"outcome"] = factSpec{kind: factString, enum: outcomes}
		result[prefix+"auth_scheme"] = factSpec{kind: factString, nullable: true, enum: auth}
		result[prefix+"rtsp_status"] = factSpec{kind: factInteger, nullable: true}
		result[prefix+"sdp_valid"] = factSpec{kind: factBool, nullable: true}
		result[prefix+"error_class"] = factSpec{kind: factString, nullable: true, enum: errors}
		result[prefix+"realm_fingerprint"] = factSpec{kind: factString, nullable: true}
	}
	return result
}

func values(items ...string) map[string]bool {
	result := make(map[string]bool, len(items))
	for _, item := range items {
		result[item] = true
	}
	return result
}

// KnowledgeVersion 返回规则包声明的版本。idempotency key 将
// run 绑定到该版本（设计 §11.3）。
func (r *RuleSet) KnowledgeVersion() string { return r.knowledgeVersion }

// RuleMeta 是附加到单条规则上的、已文档化且可直接用于访谈的元数据
// （DK-003：已知误报、已知漏报与绕过说明）。
type RuleMeta struct {
	ID                  string
	Scope               []string
	KnownFalsePositives []string
	KnownFalseNegatives []string
	BypassNotes         []string
	UnusableFields      []string
}

// RuleMeta 返回指定规则 id 的元数据，以及该规则是否存在。
func (r *RuleSet) RuleMeta(id string) (RuleMeta, bool) {
	for _, item := range r.rules {
		if item.id == id {
			unusable := make([]string, 0, len(item.unusableFields))
			for _, u := range item.unusableFields {
				unusable = append(unusable, u.path)
			}
			return RuleMeta{
				ID:                  item.id,
				Scope:               slices.Clone(item.scope),
				KnownFalsePositives: slices.Clone(item.knownFP),
				KnownFalseNegatives: slices.Clone(item.knownFN),
				BypassNotes:         slices.Clone(item.bypassNotes),
				UnusableFields:      unusable,
			}, true
		}
	}
	return RuleMeta{}, false
}

// LoadRuleSet 校验并编译一个带版本的 JSON 知识包。
func LoadRuleSet(raw []byte) (*RuleSet, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty input", errInvalidRuleSet)
	}
	if len(raw) > maxRuleSetBytes {
		return nil, fmt.Errorf("%w: input exceeds %d bytes", errInvalidRuleSet, maxRuleSetBytes)
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("%w: malformed JSON: %v", errInvalidRuleSet, err)
	}
	if err := validateRuleSchema(raw); err != nil {
		return nil, fmt.Errorf("%w: schema validation: %v", errInvalidRuleSet, err)
	}
	var wire ruleSetWire
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return nil, fmt.Errorf("%w: decode: %v", errInvalidRuleSet, err)
	}
	if err := ensureEOF(decoder); err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidRuleSet, err)
	}
	if wire.SchemaVersion != "reprobe.rules.v1" {
		return nil, fmt.Errorf("%w: schema version %q", errInvalidRuleSet, wire.SchemaVersion)
	}
	if !versionPattern.MatchString(wire.KnowledgeVersion) {
		return nil, fmt.Errorf("%w: knowledge version %q", errInvalidRuleSet, wire.KnowledgeVersion)
	}
	if len(wire.Rules) == 0 {
		return nil, fmt.Errorf("%w: zero rules", errInvalidRuleSet)
	}

	rules := make([]rule, 0, len(wire.Rules))
	ids := make(map[string]bool, len(wire.Rules))
	sequences := make(map[int]bool, len(wire.Rules))
	defaults := 0
	for _, item := range wire.Rules {
		parsed, err := loadRule(item)
		if err != nil {
			return nil, fmt.Errorf("%w: rule %q: %v", errInvalidRuleSet, item.ID, err)
		}
		if ids[item.ID] {
			return nil, fmt.Errorf("%w: duplicate rule id %q", errInvalidRuleSet, item.ID)
		}
		if sequences[item.Sequence] {
			return nil, fmt.Errorf("%w: duplicate sequence %d", errInvalidRuleSet, item.Sequence)
		}
		ids[item.ID], sequences[item.Sequence] = true, true
		if parsed.defaultRule {
			defaults++
		}
		rules = append(rules, parsed)
	}
	if defaults != 1 {
		return nil, fmt.Errorf("%w: expected exactly one default rule, got %d", errInvalidRuleSet, defaults)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].sequence < rules[j].sequence })
	return &RuleSet{schemaVersion: wire.SchemaVersion, knowledgeVersion: wire.KnowledgeVersion, rules: rules}, nil
}

func validateRuleSchema(raw []byte) error {
	schema, err := compiledRuleSchema()
	if err != nil {
		return err
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return schema.Validate(value)
}

func loadRule(w ruleWire) (rule, error) {
	switch {
	case !ruleIDPattern.MatchString(w.ID):
		return rule{}, fmt.Errorf("%w: rule id %q", errInvalidRuleSet, w.ID)
	case w.Sequence <= 0:
		return rule{}, fmt.Errorf("%w: rule %q sequence %d", errInvalidRuleSet, w.ID, w.Sequence)
	case !validVerdict(w.Verdict):
		return rule{}, fmt.Errorf("%w: rule %q verdict %q", errInvalidRuleSet, w.ID, w.Verdict)
	case !reasonPattern.MatchString(w.ReasonCode):
		return rule{}, fmt.Errorf("%w: rule %q reason code %q", errInvalidRuleSet, w.ID, w.ReasonCode)
	case !nonemptyStrings(w.Scope):
		return rule{}, fmt.Errorf("%w: rule %q has empty scope", errInvalidRuleSet, w.ID)
	case !nonemptyStrings(w.KnownFalsePositives):
		return rule{}, fmt.Errorf("%w: rule %q has empty known_false_positives", errInvalidRuleSet, w.ID)
	case !nonemptyStrings(w.KnownFalseNegatives):
		return rule{}, fmt.Errorf("%w: rule %q has empty known_false_negatives", errInvalidRuleSet, w.ID)
	case !nonemptyStrings(w.BypassNotes):
		return rule{}, fmt.Errorf("%w: rule %q has empty bypass_notes", errInvalidRuleSet, w.ID)
	case len(w.UnusableFields) == 0:
		return rule{}, fmt.Errorf("%w: rule %q has empty unusable_fields", errInvalidRuleSet, w.ID)
	}
	src, err := loadSource(w.Source)
	if err != nil {
		return rule{}, err
	}
	evidence, err := loadEvidence(w.Evidence, w.Default)
	if err != nil {
		return rule{}, err
	}
	unusable, err := loadUnusable(w.UnusableFields)
	if err != nil {
		return rule{}, err
	}
	var when *condition
	if w.Default {
		if len(w.When) != 0 {
			return rule{}, fmt.Errorf("%w: default rule %q carries a condition", errInvalidRuleSet, w.ID)
		}
	} else {
		if len(w.When) == 0 {
			return rule{}, fmt.Errorf("%w: rule %q has no condition", errInvalidRuleSet, w.ID)
		}
		when, err = parseCondition(w.When, unusable)
		if err != nil {
			return rule{}, err
		}
	}
	return rule{
		id: w.ID, sequence: w.Sequence, defaultRule: w.Default, when: when, verdict: w.Verdict, reasonCode: w.ReasonCode,
		evidence: evidence, source: src, scope: slices.Clone(w.Scope), knownFP: slices.Clone(w.KnownFalsePositives),
		knownFN: slices.Clone(w.KnownFalseNegatives), bypassNotes: slices.Clone(w.BypassNotes), unusableFields: unusable,
	}, nil
}

func loadSource(w sourceWire) (source, error) {
	allowed := values("derived_practice", "derived_synthetic", "local_experiment", "public_reference")
	switch {
	case !allowed[w.Type]:
		return source{}, fmt.Errorf("%w: source type %q", errInvalidRuleSet, w.Type)
	case strings.TrimSpace(w.Ref) == "":
		return source{}, fmt.Errorf("%w: source type %q has blank ref", errInvalidRuleSet, w.Type)
	case len(w.Ref) > 256:
		return source{}, fmt.Errorf("%w: source type %q ref exceeds 256 bytes", errInvalidRuleSet, w.Type)
	}
	if w.Type == "derived_synthetic" {
		if w.Synthetic == nil || !*w.Synthetic {
			return source{}, fmt.Errorf("%w: synthetic source %q is not labelled synthetic", errInvalidRuleSet, w.Type)
		}
	} else if w.Synthetic != nil && *w.Synthetic {
		return source{}, fmt.Errorf("%w: source type %q is falsely labelled synthetic", errInvalidRuleSet, w.Type)
	}
	return source{typeName: w.Type, ref: w.Ref, synthetic: w.Synthetic != nil && *w.Synthetic}, nil
}

func loadEvidence(w evidenceWire, defaultRule bool) (evidenceRequirement, error) {
	if defaultRule {
		if w.Mode != "all_available" {
			return evidenceRequirement{}, fmt.Errorf("%w: default evidence mode %q", errInvalidRuleSet, w.Mode)
		}
		if len(w.Kinds) != 0 {
			return evidenceRequirement{}, fmt.Errorf("%w: default evidence must not list kinds", errInvalidRuleSet)
		}
		return evidenceRequirement{mode: w.Mode}, nil
	}
	if w.Mode != "required_kinds" {
		return evidenceRequirement{}, fmt.Errorf("%w: evidence mode %q", errInvalidRuleSet, w.Mode)
	}
	if len(w.Kinds) == 0 {
		return evidenceRequirement{}, fmt.Errorf("%w: required_kinds evidence lists no kinds", errInvalidRuleSet)
	}
	seen := make(map[domain.AttemptKind]bool, len(w.Kinds))
	for _, kind := range w.Kinds {
		if !validAttemptKind(kind) {
			return evidenceRequirement{}, fmt.Errorf("%w: unknown evidence kind %q", errInvalidRuleSet, kind)
		}
		if seen[kind] {
			return evidenceRequirement{}, fmt.Errorf("%w: duplicate evidence kind %q", errInvalidRuleSet, kind)
		}
		seen[kind] = true
	}
	return evidenceRequirement{mode: w.Mode, kinds: slices.Clone(w.Kinds)}, nil
}

func loadUnusable(items []unusableFieldWire) ([]unusableField, error) {
	seen := make(map[string]bool, len(items))
	result := make([]unusableField, 0, len(items))
	for _, item := range items {
		switch {
		case strings.TrimSpace(item.Path) == "":
			return nil, fmt.Errorf("%w: unusable field has blank path", errInvalidRuleSet)
		case strings.TrimSpace(item.Reason) == "":
			return nil, fmt.Errorf("%w: unusable field %q has blank reason", errInvalidRuleSet, item.Path)
		case len(item.Path) > 128:
			return nil, fmt.Errorf("%w: unusable field %q path exceeds 128 bytes", errInvalidRuleSet, item.Path)
		case len(item.Reason) > 512:
			return nil, fmt.Errorf("%w: unusable field %q reason exceeds 512 bytes", errInvalidRuleSet, item.Path)
		case seen[item.Path]:
			return nil, fmt.Errorf("%w: duplicate unusable field %q", errInvalidRuleSet, item.Path)
		}
		seen[item.Path] = true
		result = append(result, unusableField{path: item.Path, reason: item.Reason})
	}
	if !seen[unusableLatencyPath] || !seen[unusableNetworkTTLPath] {
		return nil, fmt.Errorf("%w: unusable_fields must include %q and %q",
			errInvalidRuleSet, unusableLatencyPath, unusableNetworkTTLPath)
	}
	return result, nil
}

func parseCondition(raw json.RawMessage, unusable []unusableField) (*condition, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, fmt.Errorf("%w: condition is not a JSON object: %v", errInvalidRuleSet, err)
	}
	if len(object) != 1 {
		return nil, fmt.Errorf("%w: condition must name exactly one operator", errInvalidRuleSet)
	}
	for op, payload := range object {
		switch op {
		case "all", "any":
			var raws []json.RawMessage
			if err := json.Unmarshal(payload, &raws); err != nil || len(raws) == 0 {
				return nil, fmt.Errorf("%w: operator %q payload must be a non-empty array", errInvalidRuleSet, op)
			}
			c := &condition{op: op}
			for _, item := range raws {
				child, err := parseCondition(item, unusable)
				if err != nil {
					return nil, err
				}
				c.children = append(c.children, child)
			}
			return c, nil
		case "eq":
			var pair []json.RawMessage
			if err := json.Unmarshal(payload, &pair); err != nil || len(pair) != 2 {
				return nil, fmt.Errorf("%w: operator %q payload must be a two-element array", errInvalidRuleSet, op)
			}
			var path string
			if err := json.Unmarshal(pair[0], &path); err != nil {
				return nil, fmt.Errorf("%w: operator %q path must be a string", errInvalidRuleSet, op)
			}
			spec, err := validateFactPath(path, unusable)
			if err != nil {
				return nil, err
			}
			value, err := decodeScalar(pair[1])
			if err != nil || !validExpected(spec, value) {
				return nil, fmt.Errorf("%w: operator %q value does not match fact %q", errInvalidRuleSet, op, path)
			}
			return &condition{op: op, path: path, want: value}, nil
		case "exists":
			var path string
			if err := json.Unmarshal(payload, &path); err != nil {
				return nil, fmt.Errorf("%w: operator %q path must be a string", errInvalidRuleSet, op)
			}
			if _, err := validateFactPath(path, unusable); err != nil {
				return nil, err
			}
			return &condition{op: op, path: path}, nil
		case "all_equal":
			var paths []string
			if err := json.Unmarshal(payload, &paths); err != nil || len(paths) < 2 {
				return nil, fmt.Errorf("%w: operator %q payload must be an array with at least two paths", errInvalidRuleSet, op)
			}
			var first factSpec
			for i, path := range paths {
				spec, err := validateFactPath(path, unusable)
				if err != nil {
					return nil, err
				}
				if i > 0 && (spec.kind != first.kind || !sameEnum(spec.enum, first.enum)) {
					return nil, fmt.Errorf("%w: operator %q paths must share one fact type", errInvalidRuleSet, op)
				}
				if i == 0 {
					first = spec
				}
			}
			return &condition{op: op, paths: slices.Clone(paths)}, nil
		default:
			return nil, fmt.Errorf("%w: unknown operator %q", errInvalidRuleSet, op)
		}
	}
	return nil, fmt.Errorf("%w: condition has no operator", errInvalidRuleSet)
}

func validateFactPath(path string, unusable []unusableField) (factSpec, error) {
	for _, item := range unusable {
		if item.path == path || strings.Contains(item.path, "*") && wildcardMatch(item.path, path) {
			return factSpec{}, fmt.Errorf("%w: unusable fact %q referenced in condition", errInvalidRuleSet, path)
		}
	}
	spec, ok := factSpecs[path]
	if !ok {
		return factSpec{}, fmt.Errorf("%w: unknown fact %q", errInvalidRuleSet, path)
	}
	return spec, nil
}

func wildcardMatch(pattern, path string) bool {
	parts := strings.Split(pattern, "*")
	return len(parts) == 2 && strings.HasPrefix(path, parts[0]) && strings.HasSuffix(path, parts[1])
}

func decodeScalar(raw json.RawMessage) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if err := ensureEOF(decoder); err != nil {
		return nil, err
	}
	switch value.(type) {
	case nil, bool, string, json.Number:
		return value, nil
	default:
		return nil, fmt.Errorf("%w: expected value must be a scalar", errInvalidRuleSet)
	}
}

func validExpected(spec factSpec, value any) bool {
	if value == nil {
		return spec.nullable
	}
	switch spec.kind {
	case factString:
		s, ok := value.(string)
		return ok && (spec.enum == nil || spec.enum[s])
	case factBool:
		_, ok := value.(bool)
		return ok
	case factInteger:
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		i, err := n.Int64()
		return err == nil && i >= 100 && i <= 599
	default:
		return false
	}
}

func validVerdict(v domain.Verdict) bool {
	switch v {
	case domain.Confirmed, domain.Fixed, domain.Unauthorized, domain.Inconclusive:
		return true
	default:
		return false
	}
}

func validAttemptKind(kind domain.AttemptKind) bool {
	return kind == domain.Anonymous || kind == domain.HistoricalCredential || kind == domain.NegativeControl
}

func nonemptyStrings(items []string) bool {
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		if strings.TrimSpace(item) == "" || len(item) > 512 {
			return false
		}
	}
	return true
}

func sameEnum(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for key := range a {
		if !b[key] {
			return false
		}
	}
	return true
}

func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := walkJSON(decoder, 0); err != nil {
		return err
	}
	return ensureEOF(decoder)
}

func walkJSON(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("%w: JSON nesting exceeds %d levels", errInvalidRuleSet, maxJSONDepth)
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("%w: non-string JSON key", errInvalidRuleSet)
			}
			if seen[key] {
				return fmt.Errorf("%w: duplicate JSON key %q", errInvalidRuleSet, key)
			}
			seen[key] = true
			if err := walkJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("%w: unterminated JSON object", errInvalidRuleSet)
		}
	case '[':
		for decoder.More() {
			if err := walkJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("%w: unterminated JSON array", errInvalidRuleSet)
		}
	default:
		return fmt.Errorf("%w: unexpected JSON delimiter", errInvalidRuleSet)
	}
	return nil
}

func ensureEOF(decoder *json.Decoder) error {
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON")
		}
		return err
	}
	return nil
}
