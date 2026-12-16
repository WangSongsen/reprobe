package evaluator

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/WangSongsen/reprobe/internal/domain"
)

func TestEvaluateFailsClosed(t *testing.T) {
	valid := evidenceForGolden(t, goldenByName(t, "anonymous access is unauthorized"))
	for _, tc := range []struct {
		name  string
		rules *RuleSet
		input domain.EvidenceBundle
	}{
		{"nil rules", nil, valid},
		{"empty rules", &RuleSet{knowledgeVersion: "1.0.0"}, valid},
		{"missing version", &RuleSet{rules: []rule{{defaultRule: true}}}, valid},
		{"invalid evidence", &RuleSet{knowledgeVersion: "1.0.0", rules: []rule{{defaultRule: true}}}, domain.EvidenceBundle{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Evaluate(tc.rules, tc.input); err == nil {
				t.Fatal("Evaluate() error = nil")
			}
		})
	}

	noDefault := &RuleSet{knowledgeVersion: "1.0.0", rules: []rule{{when: &condition{op: "eq", path: "missing", want: "x"}}}}
	if _, err := Evaluate(noDefault, valid); err == nil {
		t.Fatal("Evaluate() accepted rule set without a matching rule or fallback")
	}
}

func TestConditionTruthTable(t *testing.T) {
	facts := map[string]factValue{
		"text":    {present: true, value: "same"},
		"text2":   {present: true, value: "same"},
		"other":   {present: true, value: "different"},
		"number":  {present: true, value: int64(401)},
		"null":    {present: true, value: nil},
		"boolean": {present: true, value: true},
	}
	truthy := &condition{op: "eq", path: "text", want: "same"}
	falsy := &condition{op: "eq", path: "text", want: "different"}
	for _, tc := range []struct {
		name string
		cond *condition
		want bool
	}{
		{"nil", nil, false},
		{"string equal", truthy, true},
		{"string unequal", falsy, false},
		{"number equal", &condition{op: "eq", path: "number", want: json.Number("401")}, true},
		{"bad number", &condition{op: "eq", path: "number", want: json.Number("4.01")}, false},
		{"missing", &condition{op: "eq", path: "missing", want: nil}, false},
		{"explicit null", &condition{op: "eq", path: "null", want: nil}, true},
		{"all true", &condition{op: "all", children: []*condition{truthy, truthy}}, true},
		{"all false", &condition{op: "all", children: []*condition{truthy, falsy}}, false},
		{"any true", &condition{op: "any", children: []*condition{falsy, truthy}}, true},
		{"any false", &condition{op: "any", children: []*condition{falsy, falsy}}, false},
		{"exists", &condition{op: "exists", path: "boolean"}, true},
		{"exists null", &condition{op: "exists", path: "null"}, false},
		{"equal", &condition{op: "all_equal", paths: []string{"text", "text2"}}, true},
		{"unequal", &condition{op: "all_equal", paths: []string{"text", "other"}}, false},
		{"equal missing", &condition{op: "all_equal", paths: []string{"text", "missing"}}, false},
		{"equal null", &condition{op: "all_equal", paths: []string{"text", "null"}}, false},
		{"unknown operator", &condition{op: "unknown"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := evaluateCondition(tc.cond, facts); got != tc.want {
				t.Fatalf("evaluateCondition() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestSemanticRuleLoaderHelpers(t *testing.T) {
	trueValue, falseValue := true, false
	baseSource := sourceWire{Type: "derived_practice", Ref: "provenance.md#p1"}
	for _, tc := range []struct {
		name string
		wire sourceWire
		ok   bool
	}{
		{"practice", baseSource, true},
		{"experiment", sourceWire{Type: "local_experiment", Ref: "experiment"}, true},
		{"public", sourceWire{Type: "public_reference", Ref: "reference"}, true},
		{"synthetic", sourceWire{Type: "derived_synthetic", Ref: "synthetic", Synthetic: &trueValue}, true},
		{"unknown", sourceWire{Type: "unknown", Ref: "x"}, false},
		{"blank ref", sourceWire{Type: "derived_practice", Ref: " "}, false},
		{"long ref", sourceWire{Type: "derived_practice", Ref: strings.Repeat("x", 257)}, false},
		{"unlabelled synthetic", sourceWire{Type: "derived_synthetic", Ref: "x"}, false},
		{"false synthetic", sourceWire{Type: "derived_synthetic", Ref: "x", Synthetic: &falseValue}, false},
		{"practice marked synthetic", sourceWire{Type: "derived_practice", Ref: "x", Synthetic: &trueValue}, false},
	} {
		t.Run("source "+tc.name, func(t *testing.T) {
			_, err := loadSource(tc.wire)
			if (err == nil) != tc.ok {
				t.Fatalf("loadSource() error = %v, want ok=%t", err, tc.ok)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		wire       evidenceWire
		defaultOne bool
		ok         bool
	}{
		{"default", evidenceWire{Mode: "all_available"}, true, true},
		{"default kinds", evidenceWire{Mode: "all_available", Kinds: []domain.AttemptKind{domain.Anonymous}}, true, false},
		{"default mode", evidenceWire{Mode: "required_kinds"}, true, false},
		{"required", evidenceWire{Mode: "required_kinds", Kinds: []domain.AttemptKind{domain.Anonymous}}, false, true},
		{"empty required", evidenceWire{Mode: "required_kinds"}, false, false},
		{"bad mode", evidenceWire{Mode: "other", Kinds: []domain.AttemptKind{domain.Anonymous}}, false, false},
		{"duplicate kind", evidenceWire{Mode: "required_kinds", Kinds: []domain.AttemptKind{domain.Anonymous, domain.Anonymous}}, false, false},
		{"unknown kind", evidenceWire{Mode: "required_kinds", Kinds: []domain.AttemptKind{"unknown"}}, false, false},
	} {
		t.Run("evidence "+tc.name, func(t *testing.T) {
			_, err := loadEvidence(tc.wire, tc.defaultOne)
			if (err == nil) != tc.ok {
				t.Fatalf("loadEvidence() error = %v, want ok=%t", err, tc.ok)
			}
		})
	}
}

func TestUnusableAndFactValidation(t *testing.T) {
	valid := []unusableFieldWire{
		{Path: unusableLatencyPath, Reason: "telemetry"},
		{Path: unusableNetworkTTLPath, Reason: "weak signal"},
	}
	loaded, err := loadUnusable(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateFactPath("attempt.anonymous.outcome", loaded); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"attempt.anonymous.latency_ms", unusableNetworkTTLPath, "attempt.anonymous.unknown"} {
		if _, err := validateFactPath(path, loaded); err == nil {
			t.Fatalf("accepted unusable/unknown path %q", path)
		}
	}
	for _, items := range [][]unusableFieldWire{
		nil,
		{{Path: unusableLatencyPath, Reason: "telemetry"}},
		{{Path: unusableLatencyPath, Reason: "telemetry"}, {Path: unusableLatencyPath, Reason: "duplicate"}, {Path: unusableNetworkTTLPath, Reason: "weak"}},
		{{Path: " ", Reason: "bad"}, {Path: unusableLatencyPath, Reason: "telemetry"}, {Path: unusableNetworkTTLPath, Reason: "weak"}},
		{{Path: unusableLatencyPath, Reason: " "}, {Path: unusableNetworkTTLPath, Reason: "weak"}},
		{{Path: strings.Repeat("x", 129), Reason: "bad"}, {Path: unusableLatencyPath, Reason: "telemetry"}, {Path: unusableNetworkTTLPath, Reason: "weak"}},
		{{Path: unusableLatencyPath, Reason: strings.Repeat("x", 513)}, {Path: unusableNetworkTTLPath, Reason: "weak"}},
	} {
		if _, err := loadUnusable(items); err == nil {
			t.Fatalf("loadUnusable(%#v) error = nil", items)
		}
	}
}

func TestExpectedValueTypes(t *testing.T) {
	stringSpec := factSpec{kind: factString, enum: values("digest")}
	boolSpec := factSpec{kind: factBool}
	intSpec := factSpec{kind: factInteger}
	nullable := factSpec{kind: factString, nullable: true}
	for _, tc := range []struct {
		spec  factSpec
		value any
		want  bool
	}{
		{nullable, nil, true}, {stringSpec, nil, false},
		{stringSpec, "digest", true}, {stringSpec, "basic", false}, {stringSpec, true, false},
		{boolSpec, true, true}, {boolSpec, "true", false},
		{intSpec, json.Number("100"), true}, {intSpec, json.Number("599"), true},
		{intSpec, json.Number("99"), false}, {intSpec, json.Number("600"), false},
		{intSpec, json.Number("1.5"), false}, {intSpec, 401, false},
		{factSpec{kind: 99}, "x", false},
	} {
		if got := validExpected(tc.spec, tc.value); got != tc.want {
			t.Fatalf("validExpected(%#v, %#v) = %t, want %t", tc.spec, tc.value, got, tc.want)
		}
	}
	if !sameEnum(values("a", "b"), values("b", "a")) || sameEnum(values("a"), values("a", "b")) || sameEnum(values("a"), values("b")) {
		t.Fatal("sameEnum() equality is incorrect")
	}
}

func TestJSONWalkerAndScalarRejections(t *testing.T) {
	for _, raw := range [][]byte{
		{}, []byte(`{"a":1,"a":2}`), []byte(`{"a":1} trailing`), []byte(`{"a":[1,}`),
	} {
		if rejectDuplicateKeys(raw) == nil {
			t.Fatalf("rejectDuplicateKeys(%q) error = nil", raw)
		}
	}
	if rejectDuplicateKeys([]byte(`{"a":[1,true,null,{"b":"x"}]}`)) != nil {
		t.Fatal("rejected valid nested JSON")
	}
	for _, raw := range []string{`[]`, `{}`, `1 2`} {
		if _, err := decodeScalar(json.RawMessage(raw)); err == nil {
			t.Fatalf("decodeScalar(%s) error = nil", raw)
		}
	}
	for _, raw := range []string{`null`, `true`, `"x"`, `401`} {
		if _, err := decodeScalar(json.RawMessage(raw)); err != nil {
			t.Fatalf("decodeScalar(%s): %v", raw, err)
		}
	}
}

func TestSmallValidationHelpers(t *testing.T) {
	for _, verdict := range []domain.Verdict{domain.Confirmed, domain.Fixed, domain.Unauthorized, domain.Inconclusive} {
		if !validVerdict(verdict) {
			t.Fatalf("validVerdict(%q) = false", verdict)
		}
	}
	if validVerdict("unknown") {
		t.Fatal("accepted unknown verdict")
	}
	if !nonemptyStrings([]string{"x"}) || nonemptyStrings(nil) || nonemptyStrings([]string{" "}) || nonemptyStrings([]string{strings.Repeat("x", 513)}) {
		t.Fatal("nonemptyStrings() contract broken")
	}
	if !wildcardMatch(unusableLatencyPath, "attempt.anonymous.latency_ms") || wildcardMatch("plain", "plain") || wildcardMatch("a*b*c", "axbyc") {
		t.Fatal("wildcardMatch() contract broken")
	}
}

func TestParseConditionValidation(t *testing.T) {
	unusable, err := loadUnusable([]unusableFieldWire{
		{Path: unusableLatencyPath, Reason: "telemetry"},
		{Path: unusableNetworkTTLPath, Reason: "weak"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  string
		ok   bool
	}{
		{"all", `{"all":[{"eq":["attempt.anonymous.outcome","accepted"]}]}`, true},
		{"any", `{"any":[{"eq":["attempt.anonymous.outcome","accepted"]}]}`, true},
		{"eq integer", `{"eq":["attempt.anonymous.rtsp_status",401]}`, true},
		{"exists", `{"exists":"attempt.anonymous.sdp_valid"}`, true},
		{"all equal", `{"all_equal":["attempt.anonymous.realm_fingerprint","attempt.historical_credential.realm_fingerprint"]}`, true},
		{"invalid json", `{`, false},
		{"empty object", `{}`, false},
		{"multiple operators", `{"exists":"attempt.anonymous.sdp_valid","eq":["attempt.anonymous.outcome","accepted"]}`, false},
		{"all wrong payload", `{"all":1}`, false},
		{"all empty", `{"all":[]}`, false},
		{"all bad child", `{"all":[{"unknown":true}]}`, false},
		{"eq wrong payload", `{"eq":1}`, false},
		{"eq arity", `{"eq":["attempt.anonymous.outcome"]}`, false},
		{"eq path type", `{"eq":[1,"accepted"]}`, false},
		{"eq unknown path", `{"eq":["attempt.anonymous.unknown","accepted"]}`, false},
		{"eq unusable", `{"eq":["attempt.anonymous.latency_ms",1]}`, false},
		{"eq invalid scalar", `{"eq":["attempt.anonymous.outcome",[]]}`, false},
		{"eq wrong enum", `{"eq":["attempt.anonymous.outcome","maybe"]}`, false},
		{"exists path type", `{"exists":1}`, false},
		{"exists unknown", `{"exists":"attempt.anonymous.unknown"}`, false},
		{"all equal wrong payload", `{"all_equal":1}`, false},
		{"all equal too short", `{"all_equal":["attempt.anonymous.outcome"]}`, false},
		{"all equal unknown", `{"all_equal":["attempt.anonymous.outcome","attempt.anonymous.unknown"]}`, false},
		{"all equal mixed type", `{"all_equal":["attempt.anonymous.outcome","attempt.anonymous.rtsp_status"]}`, false},
		{"unknown operator", `{"unknown":true}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseCondition(json.RawMessage(tc.raw), unusable)
			if (err == nil) != tc.ok {
				t.Fatalf("parseCondition(%s) error = %v, want ok=%t", tc.raw, err, tc.ok)
			}
		})
	}
}

func TestLoadRuleSemanticValidation(t *testing.T) {
	unusable := []unusableFieldWire{
		{Path: unusableLatencyPath, Reason: "telemetry"},
		{Path: unusableNetworkTTLPath, Reason: "weak"},
	}
	base := func() ruleWire {
		return ruleWire{
			ID: "TEST-RULE", Sequence: 1,
			When:       json.RawMessage(`{"eq":["attempt.anonymous.outcome","accepted"]}`),
			Verdict:    domain.Inconclusive,
			ReasonCode: "TEST_REASON",
			Evidence:   evidenceWire{Mode: "required_kinds", Kinds: []domain.AttemptKind{domain.Anonymous}},
			Source:     sourceWire{Type: "derived_practice", Ref: "provenance"},
			Scope:      []string{"rtsp"}, KnownFalsePositives: []string{"fp"}, KnownFalseNegatives: []string{"fn"},
			BypassNotes: []string{"bypass"}, UnusableFields: unusable,
		}
	}
	if _, err := loadRule(base()); err != nil {
		t.Fatalf("loadRule(valid): %v", err)
	}
	defaultRule := base()
	defaultRule.Default, defaultRule.When = true, nil
	defaultRule.Evidence = evidenceWire{Mode: "all_available"}
	if _, err := loadRule(defaultRule); err != nil {
		t.Fatalf("loadRule(default): %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*ruleWire)
	}{
		{"bad id", func(w *ruleWire) { w.ID = "bad" }},
		{"bad sequence", func(w *ruleWire) { w.Sequence = 0 }},
		{"bad verdict", func(w *ruleWire) { w.Verdict = "unknown" }},
		{"bad reason", func(w *ruleWire) { w.ReasonCode = "bad reason" }},
		{"empty scope", func(w *ruleWire) { w.Scope = nil }},
		{"empty false positives", func(w *ruleWire) { w.KnownFalsePositives = nil }},
		{"empty false negatives", func(w *ruleWire) { w.KnownFalseNegatives = nil }},
		{"empty bypass", func(w *ruleWire) { w.BypassNotes = nil }},
		{"empty unusable", func(w *ruleWire) { w.UnusableFields = nil }},
		{"bad source", func(w *ruleWire) { w.Source.Type = "unknown" }},
		{"bad evidence", func(w *ruleWire) { w.Evidence.Mode = "unknown" }},
		{"bad unusable", func(w *ruleWire) { w.UnusableFields[0].Reason = "" }},
		{"missing condition", func(w *ruleWire) { w.When = nil }},
		{"bad condition", func(w *ruleWire) { w.When = json.RawMessage(`{"unknown":true}`) }},
		{"default with condition", func(w *ruleWire) {
			w.Default = true
			w.Evidence = evidenceWire{Mode: "all_available"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := base()
			tc.mutate(&wire)
			if _, err := loadRule(wire); err == nil {
				t.Fatal("loadRule() error = nil")
			}
		})
	}
}

// TestInvalidRuleSetErrorsKeepSentinelAndReason proves every rejection both
// wraps errInvalidRuleSet (errors.Is compatible) and names the offending input.
func TestInvalidRuleSetErrorsKeepSentinelAndReason(t *testing.T) {
	base := decodeRuleDocument(t, readFixture(t, "knowledge", "rules.json"))
	doc := cloneDocument(t, base)
	ruleAt(doc, 1)["sequence"] = ruleAt(doc, 0)["sequence"]
	if _, err := LoadRuleSet(encodeDocument(t, doc)); err == nil {
		t.Fatal("duplicate sequence accepted")
	} else {
		if !errors.Is(err, errInvalidRuleSet) {
			t.Fatalf("error %q does not wrap errInvalidRuleSet", err)
		}
		if !strings.Contains(err.Error(), "duplicate sequence") {
			t.Fatalf("error %q lacks duplicate-sequence context", err)
		}
	}

	if _, err := parseCondition(json.RawMessage(`{"unknown":true}`), nil); err == nil {
		t.Fatal("unknown operator accepted")
	} else {
		if !errors.Is(err, errInvalidRuleSet) {
			t.Fatalf("error %q does not wrap errInvalidRuleSet", err)
		}
		if !strings.Contains(err.Error(), `unknown operator "unknown"`) {
			t.Fatalf("error %q lacks unknown-operator context", err)
		}
	}
}

func TestRuleSetInputBounds(t *testing.T) {
	if _, err := LoadRuleSet(nil); err == nil {
		t.Fatal("accepted empty rule set")
	}
	if _, err := LoadRuleSet(make([]byte, maxRuleSetBytes+1)); err == nil {
		t.Fatal("accepted oversized rule set")
	}
	if validateRuleSchema([]byte(`{`)) == nil {
		t.Fatal("schema validator accepted malformed JSON")
	}
	tooDeep := strings.Repeat("[", maxJSONDepth+1) + "0" + strings.Repeat("]", maxJSONDepth+1)
	if rejectDuplicateKeys([]byte(tooDeep)) == nil {
		t.Fatal("accepted JSON nesting beyond the loader bound")
	}
}
