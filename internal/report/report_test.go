package report

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

// fixture reads a shared domain fixture relative to the package directory.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/domain/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// buildFixtures loads the shared domain fixtures and the rule pack, so report
// tests exercise real contracts instead of hand-written doubles.
func buildFixtures(t *testing.T) (domain.RetestTask, domain.EvidenceBundle, domain.RetestResult, *evaluator.RuleSet) {
	t.Helper()
	task, err := domain.ParseRetestTask(fixture(t, "task.json"))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := domain.ParseEvidenceBundle(fixture(t, "evidence.json"), "run-01")
	if err != nil {
		t.Fatal(err)
	}
	result, err := domain.ParseRetestResult(fixture(t, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	rulesRaw, err := os.ReadFile("../../knowledge/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := evaluator.LoadRuleSet(rulesRaw)
	if err != nil {
		t.Fatal(err)
	}
	return task, bundle, result, rules
}

func TestBuildReportJSON(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	rep, err := Build(task, bundle, result, rules, nil, "lab-cam-01", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["verdict"] != "confirmed" || got["reason_code"] != "HISTORICAL_ACCEPTED_CONTROL_REJECTED" {
		t.Fatalf("report missing verdict/reason: %s", raw)
	}
	if got["asset_alias"] != "lab-cam-01" {
		t.Fatalf("report missing alias: %s", raw)
	}
	for _, forbidden := range []string{"lab-fixture", "8554", "/stream", "ref-01", "admin", "password"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("report JSON leaks %q: %s", forbidden, raw)
		}
	}
}

func TestReportRefusesOrphanEvidenceRefs(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	result.EvidenceRefs = []string{"ev-a", "ev-h", "ev-n", "ev-ghost"}
	if _, err := Build(task, bundle, result, rules, nil, "", "1.0.0"); err == nil {
		t.Fatal("Build accepted a result with an orphan evidence ref")
	}
}

func TestReportRefusesUnknownRuleIDs(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	result.KnowledgeRuleIDs = []string{"RTSP-AUTH-002", "RTSP-AUTH-999"}
	if _, err := Build(task, bundle, result, rules, nil, "", "1.0.0"); err == nil {
		t.Fatal("Build accepted a result with an unknown rule id")
	}
}

func TestMarkdownMarksAdvisoryNonAuthoritative(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	adv := Advisory{Summary: "人工复核建议：确认设备固件版本后再判定。", EvidenceRefs: []string{"ev-a", "ev-h"}}
	rep, err := Build(task, bundle, result, rules, &adv, "", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	md := rep.Markdown()
	for _, want := range []string{"confirmed", "HISTORICAL_ACCEPTED_CONTROL_REJECTED", "非判定内容", "人工复核建议"} {
		if !strings.Contains(string(md), want) {
			t.Fatalf("markdown missing %q: %s", want, md)
		}
	}
	for _, forbidden := range []string{"lab-fixture", "8554", "/stream", "ref-01"} {
		if strings.Contains(string(md), forbidden) {
			t.Fatalf("markdown leaks %q: %s", forbidden, md)
		}
	}
}

func TestReportRejectsEmptyRuleMetadata(t *testing.T) {
	t.Parallel()
	task, bundle, result, _ := buildFixtures(t)
	empty := &evaluator.RuleSet{}
	if _, err := Build(task, bundle, result, empty, nil, "", "1.0.0"); err == nil {
		t.Fatal("Build accepted a result bound to a rule set without the rule")
	}
}

// TestBuildSortsRuleNotes pins the byte-stable contract: regardless of the
// order the evaluator recorded rule ids in, the assembled report emits rule
// notes sorted by rule id.
func TestBuildSortsRuleNotes(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	result.KnowledgeRuleIDs = []string{"RTSP-AUTH-006", "RTSP-AUTH-001", "RTSP-AUTH-003"}
	rep, err := Build(task, bundle, result, rules, nil, "", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		RuleNotes []struct {
			RuleID string `json:"rule_id"`
		} `json:"rule_notes"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := []string{"RTSP-AUTH-001", "RTSP-AUTH-003", "RTSP-AUTH-006"}
	if len(got.RuleNotes) != len(want) {
		t.Fatalf("rule notes = %+v, want %v", got.RuleNotes, want)
	}
	for i, id := range want {
		if got.RuleNotes[i].RuleID != id {
			t.Fatalf("rule notes = %+v, want sorted %v", got.RuleNotes, want)
		}
	}
}

// TestMarkdownRendersRuleScope pins the human report contract: the rule
// notes carry the same scope metadata the JSON section does.
func TestMarkdownRendersRuleScope(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	rep, err := Build(task, bundle, result, rules, nil, "", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	md := string(rep.Markdown())
	if !strings.Contains(md, "适用范围: rtsp, digest") {
		t.Fatalf("markdown rule notes missing scope: %s", md)
	}
}

// TestMarkdownRendersRealmFingerprint pins the evidence table contract: the
// realm fingerprint column is part of the human report so two runs against
// the same digest realm are comparable by eye.
func TestMarkdownRendersRealmFingerprint(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	rep, err := Build(task, bundle, result, rules, nil, "", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	md := string(rep.Markdown())
	if !strings.Contains(md, "realm 指纹") {
		t.Fatalf("markdown evidence table missing realm fingerprint column: %s", md)
	}
	if !strings.Contains(md, "hmac-sha256:v1:bbb") {
		t.Fatalf("markdown evidence table missing realm fingerprint value: %s", md)
	}
}

// TestJSONAdvisoryAlwaysMarkedNonAuthoritative pins design §5.4: whenever
// the advisory object is present in the machine report it carries the
// explicit non_authoritative marker, so no consumer can mistake it for the
// deterministic conclusion.
func TestJSONAdvisoryAlwaysMarkedNonAuthoritative(t *testing.T) {
	t.Parallel()
	task, bundle, result, rules := buildFixtures(t)
	adv := &Advisory{Summary: "人工复核建议。", EvidenceRefs: []string{"ev-a"}}
	rep, err := Build(task, bundle, result, rules, adv, "", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"non_authoritative": true`) {
		t.Fatalf("advisory JSON missing non_authoritative marker: %s", raw)
	}
	if strings.Contains(string(raw), `"non_authoritative": false`) {
		t.Fatalf("advisory JSON must never carry a false marker: %s", raw)
	}
}
