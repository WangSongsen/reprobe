package domain

import "testing"

func TestParseRetestResult(t *testing.T) {
	t.Parallel()
	raw := fixture(t, "result")
	for _, verdict := range []string{"confirmed", "fixed", "unauthorized", "inconclusive"} {
		r, err := ParseRetestResult(replace(t, raw, "confirmed", verdict))
		if err != nil || string(r.Verdict) != verdict {
			t.Errorf("ParseRetestResult(%s) = %q, %v", verdict, r.Verdict, err)
		}
	}
	for _, tc := range []struct{ old, next string }{
		{"result.v1", "result.v2"}, {"task-01", "../task"}, {"run-01", ""}, {"confirmed", "unknown"},
		{"HISTORICAL_ACCEPTED_CONTROL_REJECTED", "free text"}, {`"ev-h"`, `"ev-a"`}, {`["ev-a", "ev-h", "ev-n"]`, "[]"},
		{"ev-a", "rtsp://host"}, {`["RTSP-AUTH-002"]`, "null"}, {"RTSP-AUTH-002", ""},
		{"1.0.0", ""}, {"normalized_task_hash", "task_hash"}, {"sha256:4", "sha256:"}, {"sha256:4", "sha256:X"},
		{"02Z", "02"}, {`"run_id":`, `"run_id":"run-02","run_id":`}, {"{", `{"notes":"secret",`},
	} {
		if _, err := ParseRetestResult(replace(t, raw, tc.old, tc.next)); err == nil {
			t.Errorf("accepted %q -> %q", tc.old, tc.next)
		}
	}
}

func TestValidateResultBinding(t *testing.T) {
	t.Parallel()
	task, err := ParseRetestTask(fixture(t, "task"))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ParseEvidenceBundle(fixture(t, "evidence"), "run-01")
	if err != nil {
		t.Fatal(err)
	}
	raw := fixture(t, "result")
	result, err := ParseRetestResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateResultBinding(result, task, bundle); err != nil {
		t.Fatal(err)
	}
	for old, next := range map[string]string{"run-01": "run-02", "task-01": "task-02", "ev-a": "ev-other", "sha256:4": "sha256:5"} {
		changed, err := ParseRetestResult(replace(t, raw, old, next))
		if err != nil {
			t.Fatal(err)
		}
		if ValidateResultBinding(changed, task, bundle) == nil {
			t.Errorf("accepted mismatched %s", old)
		}
	}
}
