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
