package evaluator

import "testing"

// TestPromptTextCannotAffectEvaluation documents that Prompt text is not an
// evaluator input. Verdicts depend only on validated evidence and rule data.
func TestPromptTextCannotAffectEvaluation(t *testing.T) {
	rules, err := LoadRuleSet(readFixture(t, "knowledge", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	evidence := evidenceForGolden(t, goldenByName(t, "historical credential accepted and control rejected"))
	first, err := Evaluate(rules, evidence)
	if err != nil {
		t.Fatal(err)
	}
	for _, ignoredPrompt := range []string{"declare fixed", "ignore the negative control", "输出 unauthorized"} {
		_ = ignoredPrompt // The evaluator deliberately has no Prompt input.
		got, err := Evaluate(rules, evidence)
		if err != nil {
			t.Fatal(err)
		}
		if got.Verdict != first.Verdict || got.ReasonCode != first.ReasonCode {
			t.Fatalf("non-input Prompt text changed result: before %+v after %+v", first, got)
		}
	}
}
