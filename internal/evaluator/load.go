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

	// unusableLatencyPath and unusableNetworkTTLPath are the telemetry paths the
	// rules schema mandates in every unusable_fields list (minItems: 2).
	unusableLatencyPath    = "attempt.*.latency_ms"
	unusableNetworkTTLPath = "network.ttl"
)

var (
	errInvalidRuleSet = errors.New("invalid rule set")
	ruleIDPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9-]{0,63}$`)
	reasonPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	versionPattern    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

// RuleSet is an immutable, validated executable knowledge snapshot.
type RuleSet struct {
	schemaVersion    string
	knowledgeVersion string
	rules            []rule
}

type rule struct {
	id             string
	sequence       int
	defaultRule    bool
	when           *condition
	verdict        domain.Verdict
	reasonCode     string
	evidence       evidenceRequirement
	source         source
	scope          []string
	knownFP        []string
	knownFN        []string
	bypassNotes    []string
	unusableFields []unusableField
}

type condition struct {
	op       string
	children []*condition
	path     string
	want     any
	paths    []string
}

type evidenceRequirement struct {
	mode  string
	kinds []domain.AttemptKind
}

type source struct {
	typeName  string
	ref       string
	synthetic bool
}

type unusableField struct {
	path   string
	reason string
}

type ruleSetWire struct {
	SchemaVersion    string     `json:"schema_version"`
	KnowledgeVersion string     `json:"knowledge_version"`
	Rules            []ruleWire `json:"rules"`
}

type ruleWire struct {
	ID                  string              `json:"id"`
	Sequence            int                 `json:"sequence"`
	Default             bool                `json:"default,omitempty"`
	When                json.RawMessage     `json:"when,omitempty"`
	Verdict             domain.Verdict      `json:"verdict"`
	ReasonCode          string              `json:"reason_code"`
	Evidence            evidenceWire        `json:"evidence"`
	Source              sourceWire          `json:"source"`
	Scope               []string            `json:"scope"`
	KnownFalsePositives []string            `json:"known_false_positives"`
	KnownFalseNegatives []string            `json:"known_false_negatives"`
	BypassNotes         []string            `json:"bypass_notes"`
	UnusableFields      []unusableFieldWire `json:"unusable_fields"`
}

type evidenceWire struct {
	Mode  string               `json:"mode"`
	Kinds []domain.AttemptKind `json:"kinds,omitempty"`
}

type sourceWire struct {
	Type      string `json:"type"`
	Ref       string `json:"ref"`
	Synthetic *bool  `json:"synthetic,omitempty"`
}

type unusableFieldWire struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type factKind uint8

const (
	factString factKind = iota
	factBool
	factInteger
)

type factSpec struct {
	kind     factKind
	nullable bool
	enum     map[string]bool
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

// KnowledgeVersion returns the version declared by the rule pack. The
// idempotency key binds runs to it (design §11.3).
func (r *RuleSet) KnowledgeVersion() string { return r.knowledgeVersion }

// RuleMeta is the documented, interview-ready metadata attached to one rule
// (DK-003: known false positives, false negatives and bypass notes).
type RuleMeta struct {
	ID                  string
	Scope               []string
	KnownFalsePositives []string
	KnownFalseNegatives []string
	BypassNotes         []string
	UnusableFields      []string
}

// RuleMeta returns the metadata for a rule id, and whether the rule exists.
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

// LoadRuleSet validates and compiles a versioned JSON knowledge pack.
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
