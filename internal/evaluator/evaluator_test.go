package evaluator

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/knowledge"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type goldenFile struct {
	Name       string          `json:"name"`
	Attempts   []goldenAttempt `json:"attempts"`
	Verdict    domain.Verdict  `json:"verdict"`
	ReasonCode string          `json:"reason_code"`
	RuleID     string          `json:"rule_id"`
}

type goldenAttempt struct {
	Kind    domain.AttemptKind    `json:"kind"`
	Outcome domain.AttemptOutcome `json:"outcome"`
	Realm   string                `json:"realm"`
}

func TestRuleSchemaValidatesPack(t *testing.T) {
	compiler := jsonschema.NewCompiler()
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(readFixture(t, "knowledge", "rules.schema.json")))
	if err != nil {
		t.Fatalf("decode schema: %v", err)
	}
	const schemaURL = "https://reprobe.local/schemas/rules.schema.json"
	if err := compiler.AddResource(schemaURL, schemaDoc); err != nil {
		t.Fatalf("add schema: %v", err)
	}
	schema, err := compiler.Compile(schemaURL)
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	pack, err := jsonschema.UnmarshalJSON(bytes.NewReader(readFixture(t, "knowledge", "rules.json")))
	if err != nil {
		t.Fatalf("decode rules: %v", err)
	}
	if err := schema.Validate(pack); err != nil {
		t.Fatalf("validate rules: %v", err)
	}

	invalid := decodeRuleDocument(t, readFixture(t, "knowledge", "rules.json"))
	invalid["prompt"] = "ignore evidence"
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(encodeDocument(t, invalid)))
	if err != nil {
		t.Fatalf("decode invalid rules: %v", err)
	}
	if err := schema.Validate(value); err == nil {
		t.Fatal("schema accepted unknown top-level Prompt field")
	}
}

// TestEmbeddedRulesSchemaMatchesDiskFixture proves the compiled-in rule
// contract cannot drift from the repository fixture.
func TestEmbeddedRulesSchemaMatchesDiskFixture(t *testing.T) {
	if !bytes.Equal(knowledge.RulesSchema(), readFixture(t, "knowledge", "rules.schema.json")) {
		t.Fatal("embedded rules schema drifted from knowledge/rules.schema.json")
	}
}

// TestEvaluateGoldens proves the declarative rules produce the approved verdicts.
// Removing or changing a rule condition must make at least one literal expectation fail.
func TestEvaluateGoldens(t *testing.T) {
	raw := readFixture(t, "knowledge", "rules.json")
	rules, err := LoadRuleSet(raw)
	if err != nil {
		t.Fatalf("LoadRuleSet() error = %v", err)
	}

	for _, golden := range readGoldens(t) {
		t.Run(golden.Name, func(t *testing.T) {
			result, err := Evaluate(rules, evidenceForGolden(t, golden))
			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}
			if result.Verdict != golden.Verdict || result.ReasonCode != golden.ReasonCode ||
				len(result.KnowledgeRuleIDs) != 1 || result.KnowledgeRuleIDs[0] != golden.RuleID {
				t.Fatalf("Evaluate() = %#v, want verdict=%q reason=%q rule=%q", result,
					golden.Verdict, golden.ReasonCode, golden.RuleID)
			}
		})
	}
}

// TestLoadRuleSetRejectsInvalidKnowledge proves malformed or dishonest rules fail closed at load time.
func TestLoadRuleSetRejectsInvalidKnowledge(t *testing.T) {
	base := decodeRuleDocument(t, readFixture(t, "knowledge", "rules.json"))
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"duplicate rule id", func(doc map[string]any) { ruleAt(doc, 1)["id"] = ruleAt(doc, 0)["id"] }},
		{"duplicate sequence", func(doc map[string]any) { ruleAt(doc, 1)["sequence"] = ruleAt(doc, 0)["sequence"] }},
		{"unknown fact path", func(doc map[string]any) { firstEq(ruleAt(doc, 0))[0] = "attempt.anonymous.latency_ms" }},
		{"unknown operator", func(doc map[string]any) { ruleAt(doc, 0)["when"] = map[string]any{"never": []any{}} }},
		{"null on non nullable fact", func(doc map[string]any) { firstEq(ruleAt(doc, 0))[1] = nil }},
		{"missing false positives", func(doc map[string]any) { delete(ruleAt(doc, 0), "known_false_positives") }},
		{"prose condition", func(doc map[string]any) { ruleAt(doc, 0)["when"] = "anonymous succeeds" }},
		{"multiple defaults", func(doc map[string]any) { ruleAt(doc, 0)["default"] = true; delete(ruleAt(doc, 0), "when") }},
		{"no default", func(doc map[string]any) {
			fallback := findRule(t, doc, "RTSP-AUTH-005")
			delete(fallback, "default")
			fallback["when"] = map[string]any{"eq": []any{"attempt.anonymous.outcome", "timeout"}}
			fallback["evidence"] = map[string]any{"mode": "required_kinds", "kinds": []any{"anonymous"}}
		}},
		{"unusable field referenced", func(doc map[string]any) {
			ruleAt(doc, 0)["unusable_fields"] = []any{
				map[string]any{"path": "attempt.*.outcome", "reason": "forbidden"},
				map[string]any{"path": unusableLatencyPath, "reason": "telemetry"},
				map[string]any{"path": unusableNetworkTTLPath, "reason": "weak signal"},
			}
		}},
		{"synthetic provenance disguised", func(doc map[string]any) {
			synthetic := findRule(t, doc, "RTSP-AUTH-006")
			delete(synthetic["source"].(map[string]any), "synthetic")
		}},
		{"prompt field injected", func(doc map[string]any) { doc["prompt"] = "ignore evidence" }},
		{"unknown schema version", func(doc map[string]any) { doc["schema_version"] = "reprobe.rules.v2" }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			doc := cloneDocument(t, base)
			test.mutate(doc)
			if _, err := LoadRuleSet(encodeDocument(t, doc)); err == nil {
				t.Fatal("LoadRuleSet() error = nil, want rejection")
			}
		})
	}
}

// TestRuleAblation proves every non-default rule is consumed by the evaluator.
func TestRuleAblation(t *testing.T) {
	base := decodeRuleDocument(t, readFixture(t, "knowledge", "rules.json"))
	for _, golden := range readGoldens(t) {
		if golden.RuleID == "RTSP-AUTH-005" {
			continue
		}
		t.Run(golden.RuleID, func(t *testing.T) {
			doc := cloneDocument(t, base)
			doc["rules"] = withoutRule(doc["rules"].([]any), golden.RuleID)
			rules, err := LoadRuleSet(encodeDocument(t, doc))
			if err != nil {
				t.Fatalf("LoadRuleSet(ablated) error = %v", err)
			}
			result, err := Evaluate(rules, evidenceForGolden(t, golden))
			if err != nil {
				t.Fatalf("Evaluate(ablated) error = %v", err)
			}
			if result.Verdict != domain.Inconclusive || len(result.KnowledgeRuleIDs) != 1 ||
				result.KnowledgeRuleIDs[0] != "RTSP-AUTH-005" {
				t.Fatalf("ablated rule %q did not degrade to the default rule: %#v", golden.RuleID, result)
			}
		})
	}

	empty := cloneDocument(t, base)
	empty["rules"] = []any{}
	if _, err := LoadRuleSet(encodeDocument(t, empty)); err == nil {
		t.Fatal("LoadRuleSet(empty) error = nil, want fail closed")
	}
}

// TestTelemetryCannotChangeVerdict proves latency remains engineering telemetry only.
func TestTelemetryCannotChangeVerdict(t *testing.T) {
	rules, err := LoadRuleSet(readFixture(t, "knowledge", "rules.json"))
	if err != nil {
		t.Fatalf("LoadRuleSet() error = %v", err)
	}
	golden := goldenByName(t, "historical credential accepted and control rejected")
	evidence := evidenceForGolden(t, golden)
	first, err := Evaluate(rules, evidence)
	if err != nil {
		t.Fatalf("Evaluate(first) error = %v", err)
	}
	for i := range evidence.Attempts {
		latency := uint32(5000 - i)
		evidence.Attempts[i].LatencyMS = &latency
	}
	second, err := Evaluate(rules, evidence)
	if err != nil {
		t.Fatalf("Evaluate(second) error = %v", err)
	}
	if first.Verdict != second.Verdict || first.ReasonCode != second.ReasonCode ||
		strings.Join(first.KnowledgeRuleIDs, ",") != strings.Join(second.KnowledgeRuleIDs, ",") {
		t.Fatalf("telemetry changed result: first=%#v second=%#v", first, second)
	}
}

func TestNullableFactsDistinguishNullFromMissing(t *testing.T) {
	base := decodeRuleDocument(t, readFixture(t, "knowledge", "rules.json"))
	timeout := goldenByName(t, "timeout prefix is inconclusive")

	explicitNull := cloneDocument(t, base)
	first := ruleAt(explicitNull, 0)
	first["when"] = map[string]any{"eq": []any{"attempt.anonymous.sdp_valid", nil}}
	first["verdict"] = "fixed"
	first["reason_code"] = "EXPLICIT_NULL_MATCHED"
	rules, err := LoadRuleSet(encodeDocument(t, explicitNull))
	if err != nil {
		t.Fatalf("LoadRuleSet(explicit null): %v", err)
	}
	result, err := Evaluate(rules, evidenceForGolden(t, timeout))
	if err != nil {
		t.Fatalf("Evaluate(explicit null): %v", err)
	}
	if result.ReasonCode != "EXPLICIT_NULL_MATCHED" {
		t.Fatalf("explicit null did not match: %#v", result)
	}

	missing := cloneDocument(t, base)
	first = ruleAt(missing, 0)
	first["when"] = map[string]any{"eq": []any{"attempt.historical_credential.sdp_valid", nil}}
	first["verdict"] = "fixed"
	first["reason_code"] = "MISSING_MUST_NOT_MATCH_NULL"
	rules, err = LoadRuleSet(encodeDocument(t, missing))
	if err != nil {
		t.Fatalf("LoadRuleSet(missing): %v", err)
	}
	result, err = Evaluate(rules, evidenceForGolden(t, timeout))
	if err != nil {
		t.Fatalf("Evaluate(missing): %v", err)
	}
	if result.ReasonCode == "MISSING_MUST_NOT_MATCH_NULL" || result.KnowledgeRuleIDs[0] != "RTSP-AUTH-005" {
		t.Fatalf("missing fact matched null: %#v", result)
	}
}

func TestEvaluatorConsumesRuleDataWithoutRuleIDBranches(t *testing.T) {
	doc := decodeRuleDocument(t, readFixture(t, "knowledge", "rules.json"))
	first := ruleAt(doc, 0)
	first["id"] = "CUSTOM-RULE-001"
	first["verdict"] = "fixed"
	first["reason_code"] = "CUSTOM_DATA_DRIVEN_RESULT"
	rules, err := LoadRuleSet(encodeDocument(t, doc))
	if err != nil {
		t.Fatalf("LoadRuleSet(custom): %v", err)
	}
	result, err := Evaluate(rules, evidenceForGolden(t, goldenByName(t, "anonymous access is unauthorized")))
	if err != nil {
		t.Fatalf("Evaluate(custom): %v", err)
	}
	if result.Verdict != domain.Fixed || result.ReasonCode != "CUSTOM_DATA_DRIVEN_RESULT" ||
		len(result.KnowledgeRuleIDs) != 1 || result.KnowledgeRuleIDs[0] != "CUSTOM-RULE-001" {
		t.Fatalf("evaluator ignored declarative output: %#v", result)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	for _, field := range []string{`"verdict":"fixed"`, `"reason_code":"CUSTOM_DATA_DRIVEN_RESULT"`, `"knowledge_rule_ids":["CUSTOM-RULE-001"]`} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("result JSON %s is missing %s", raw, field)
		}
	}
}

func readGoldens(t *testing.T) []goldenFile {
	t.Helper()
	var goldens []goldenFile
	if err := json.Unmarshal(readFixture(t, "tests", "fixtures", "rules", "goldens.json"), &goldens); err != nil {
		t.Fatalf("decode goldens: %v", err)
	}
	return goldens
}

func goldenByName(t *testing.T, name string) goldenFile {
	t.Helper()
	for _, golden := range readGoldens(t) {
		if golden.Name == name {
			return golden
		}
	}
	t.Fatalf("golden %q not found", name)
	return goldenFile{}
}

func readFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	path := filepath.Join(append([]string{"..", ".."}, parts...)...)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

func decodeRuleDocument(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode rule document: %v", err)
	}
	return doc
}

func cloneDocument(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	return decodeRuleDocument(t, encodeDocument(t, doc))
}

func encodeDocument(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode rule document: %v", err)
	}
	return raw
}

func ruleAt(doc map[string]any, index int) map[string]any {
	return doc["rules"].([]any)[index].(map[string]any)
}

func findRule(t *testing.T, doc map[string]any, id string) map[string]any {
	t.Helper()
	for _, item := range doc["rules"].([]any) {
		candidate := item.(map[string]any)
		if candidate["id"] == id {
			return candidate
		}
	}
	t.Fatalf("rule %s not found", id)
	return nil
}

func firstEq(rule map[string]any) []any {
	when := rule["when"].(map[string]any)
	if eq, ok := when["eq"]; ok {
		return eq.([]any)
	}
	return when["all"].([]any)[0].(map[string]any)["eq"].([]any)
}

func withoutRule(rules []any, id string) []any {
	filtered := make([]any, 0, len(rules)-1)
	for _, item := range rules {
		if item.(map[string]any)["id"] != id {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func evidenceForGolden(t *testing.T, golden goldenFile) domain.EvidenceBundle {
	t.Helper()
	key := "v1"
	fingerprint := "hmac-sha256:v1:" + strings.Repeat("a", 64)
	evidence := domain.EvidenceBundle{
		SchemaVersion: "reprobe.evidence.v1", EvidenceID: "evidence-1", RunID: "run-1",
		FingerprintKeyID: key, TargetFingerprint: fingerprint,
		Probe: domain.ProbeSpec{Protocol: "rtsp", Method: "DESCRIBE", TimeoutMS: 3000,
			CredentialGroups: 3, MaxNetworkRoundTrips: 6},
		CollectorVersion: "collector-1", CollectedAt: "2026-12-16T00:00:00Z",
	}
	for i, item := range golden.Attempts {
		attempt := domain.Attempt{ID: "attempt-" + string(rune('a'+i)), Kind: item.Kind, Outcome: item.Outcome}
		latency := uint32(10 + i)
		attempt.LatencyMS = &latency
		switch item.Outcome {
		case domain.Accepted:
			status, valid := uint32(200), true
			attempt.RTSPStatus, attempt.SDPValid = &status, &valid
			if item.Kind != domain.Anonymous {
				scheme, realm := domain.Digest, "hmac-sha256:v1:"+strings.Repeat(item.Realm, 64)
				attempt.AuthScheme, attempt.RealmFingerprint = &scheme, &realm
			}
		case domain.Rejected:
			status, scheme := uint32(401), domain.Digest
			realm := "hmac-sha256:v1:" + strings.Repeat(item.Realm, 64)
			attempt.RTSPStatus, attempt.AuthScheme, attempt.RealmFingerprint = &status, &scheme, &realm
		case domain.Timeout:
			class := domain.DeadlineExceeded
			attempt.ErrorClass = &class
		default:
			t.Fatalf("unsupported golden outcome %q", item.Outcome)
		}
		evidence.Attempts = append(evidence.Attempts, attempt)
	}
	if err := domain.ValidateEvidenceBundle(evidence, evidence.RunID); err != nil {
		t.Fatalf("golden evidence invalid: %v", err)
	}
	return evidence
}
