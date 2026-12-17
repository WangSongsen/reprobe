package app

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDispatchNextEmptyQueueRedactedNoop pins the scheduler-cell contract the
// `dispatch next --json` command exposes: an empty queue produces a redacted
// noop decision and a nil error (the CLI exits zero), so no model may be
// invoked for empty queues (design §11.2.5).
func TestDispatchNextEmptyQueueRedactedNoop(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	dec, err := DispatchNext(t.Context(), DispatchConfig{
		TasksDir:       env.TasksDir,
		ArtifactsRoot:  env.ArtifactsRoot,
		KnowledgeRules: env.KnowledgeRules,
		Key:            env.Key,
	})
	if err != nil {
		t.Fatalf("empty queue dispatch: %v", err)
	}
	if dec.Action != "noop" || dec.ReasonCode != "no_work" || dec.TaskHandle != "" || dec.RunID != "" {
		t.Fatalf("empty queue decision = %+v, want redacted noop", dec)
	}
	// The CLI prints exactly this JSON: it must carry no target or
	// credential references (the all-links-redacted contract).
	raw, err := json.Marshal(dec)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"lab-fixture", "8554", "/stream", "ref-01", "rtsp_weak_credential"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("noop decision leaks %q: %s", forbidden, raw)
		}
	}
}
