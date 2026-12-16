package artifacts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFinalizeIdempotent(t *testing.T) {
	store, root := openStore(t)
	run, runID := probeRun(t, store)
	opts := FinalizeOptions{Advisory: advisoryFixture(t), Report: testReport}
	if err := run.Finalize(opts); err != nil {
		t.Fatalf("first Finalize: %v", err)
	}
	completionPath := filepath.Join(root, "runs", runID, "completion.json")
	first := mustRead(t, completionPath)
	if err := run.Finalize(opts); err != nil {
		t.Fatalf("second Finalize: %v", err)
	}
	second := mustRead(t, completionPath)
	if string(first) != string(second) {
		t.Fatal("second Finalize rewrote completion.json")
	}
	if err := store.Verify(runID); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// Crash window 4: crash after derived artifacts are attached but before the
// completion rename. The next Begin resumes the same run and finalize can be
// re-run; core is never rewritten and no new run is created.
func TestCrashBeforeCompletionResumeFinalize(t *testing.T) {
	store, root := openStore(t)
	run, runID := probeRun(t, store)
	opts := FinalizeOptions{
		Advisory: advisoryFixture(t),
		Report:   testReport,
		Audit:    []byte(`{"log_ref":"octobus-access-42"}`),
	}
	if err := run.Finalize(opts); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	// Simulate the crash window: everything written except completion.json.
	completionPath := filepath.Join(root, "runs", runID, "completion.json")
	if err := os.Remove(completionPath); err != nil {
		t.Fatalf("remove completion: %v", err)
	}
	coreBefore := mustRead(t, filepath.Join(root, "runs", runID, "core", "result.json"))

	resumed, action, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("resume Begin: %v", err)
	}
	if action != ActionResume || resumed.ID() != runID {
		t.Fatalf("resume: action=%v id=%q, want ActionResume on %q", action, resumed.ID(), runID)
	}
	// Derived artifacts survived the crash window.
	for _, name := range []string{"advisory-staging/advisory.json", "report.md", "audit-manifest.json"} {
		if _, err := os.Stat(filepath.Join(root, "runs", runID, name)); err != nil {
			t.Fatalf("derived artifact %s lost: %v", name, err)
		}
	}
	// Re-run finalize: the missing completion is restored.
	if err := resumed.Finalize(opts); err != nil {
		t.Fatalf("resumed Finalize: %v", err)
	}
	if _, err := os.Stat(completionPath); err != nil {
		t.Fatalf("completion.json not restored: %v", err)
	}
	if err := store.Verify(runID); err != nil {
		t.Fatalf("Verify after resume: %v", err)
	}
	// Core was never touched by the recovery.
	if got := mustRead(t, filepath.Join(root, "runs", runID, "core", "result.json")); string(got) != string(coreBefore) {
		t.Fatal("core changed during resume")
	}
	if dirs := listRunDirs(t, root); len(dirs) != 1 {
		t.Fatalf("resume created extra run dirs: %v", dirs)
	}
}

// WriteCore must reject artifacts that do not match the declared idempotency
// key or the run id, and must leave no core behind on failure.
func TestWriteCoreBindingMismatchRejected(t *testing.T) {
	cases := []struct {
		name string
		core func(t *testing.T, runID string) (task, evidence, result []byte)
	}{
		{"result run id mismatch", func(t *testing.T, runID string) ([]byte, []byte, []byte) {
			task, evidence, _ := coreFixtures(t, runID)
			return task, evidence, patchedFixture(t, "result.json", map[string]any{"run_id": "run-elsewhere"})
		}},
		{"result hash mismatch", func(t *testing.T, runID string) ([]byte, []byte, []byte) {
			task, evidence, _ := coreFixtures(t, runID)
			return task, evidence, patchedFixture(t, "result.json", map[string]any{"normalized_task_hash": "sha256:" + strings.Repeat("0", 64)})
		}},
		{"result knowledge version mismatch", func(t *testing.T, runID string) ([]byte, []byte, []byte) {
			task, evidence, _ := coreFixtures(t, runID)
			return task, evidence, patchedFixture(t, "result.json", map[string]any{"knowledge_version": "9.9.9"})
		}},
		{"task id mismatch", func(t *testing.T, runID string) ([]byte, []byte, []byte) {
			_, evidence, result := coreFixtures(t, runID)
			return patchedFixture(t, "task.json", map[string]any{"task_id": "task-02"}), evidence, result
		}},
		{"evidence run id mismatch", func(t *testing.T, runID string) ([]byte, []byte, []byte) {
			task, _, result := coreFixtures(t, runID)
			return task, patchedFixture(t, "evidence.json", map[string]any{"run_id": "run-elsewhere"}), result
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, root := openStore(t)
			run, runID := storeBegin(t, store)
			task, evidence, result := tc.core(t, runID)
			if err := run.WriteCore(task, evidence, result); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("WriteCore: err = %v, want ErrInvalidInput", err)
			}
			// No core file and no manifest may survive a rejected write.
			dir := filepath.Join(root, "runs", runID)
			if _, err := os.Stat(filepath.Join(dir, "core-manifest.json")); err == nil {
				t.Fatal("manifest written despite rejected core")
			}
			entries, err := os.ReadDir(filepath.Join(dir, "core"))
			if err != nil {
				t.Fatalf("ReadDir core: %v", err)
			}
			for _, entry := range entries {
				if entry.Name() != ".tmp-" && len(entry.Name()) > 0 && entry.Name()[0] != '.' {
					t.Fatalf("unexpected core entry after rejected write: %s", entry.Name())
				}
			}
			// The run stays usable: a valid write afterwards succeeds.
			goodTask, goodEvidence, goodResult := coreFixtures(t, runID)
			if err := run.WriteCore(goodTask, goodEvidence, goodResult); err != nil {
				t.Fatalf("valid WriteCore after rejection: %v", err)
			}
			if err := run.MarkProbeComplete(); err != nil {
				t.Fatalf("MarkProbeComplete: %v", err)
			}
		})
	}
}

// A malformed artifact is rejected with ErrInvalidInput while the underlying
// domain parse error stays visible in the message: the cause is preserved,
// not discarded, so the caller can tell malformed JSON from a binding
// mismatch.
func TestWriteCoreMalformedArtifactPreservesParseCause(t *testing.T) {
	cases := []struct {
		name, artifact, cause string
		mangle                func(task, evidence, result []byte) ([]byte, []byte, []byte)
	}{
		{"task", "task artifact", "invalid retest task", func(task, evidence, result []byte) ([]byte, []byte, []byte) {
			return []byte("not json"), evidence, result
		}},
		{"evidence", "evidence artifact", "invalid evidence bundle", func(task, evidence, result []byte) ([]byte, []byte, []byte) {
			return task, []byte("not json"), result
		}},
		{"result", "result artifact", "invalid retest result", func(task, evidence, result []byte) ([]byte, []byte, []byte) {
			return task, evidence, []byte("not json")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := openStore(t)
			run, runID := storeBegin(t, store)
			task, evidence, result := coreFixtures(t, runID)
			task, evidence, result = tc.mangle(task, evidence, result)
			err := run.WriteCore(task, evidence, result)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("WriteCore: err = %v, want ErrInvalidInput", err)
			}
			if !strings.Contains(err.Error(), tc.artifact) {
				t.Fatalf("WriteCore: err = %v, want it to name the %s", err, tc.artifact)
			}
			if !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("WriteCore: err = %v, want the underlying cause %q preserved", err, tc.cause)
			}
		})
	}
}

func TestWriteCoreRefusedAfterTamperedMarker(t *testing.T) {
	store, root := openStore(t)
	run, runID := probeRun(t, store)
	flipByte(t, filepath.Join(root, "runs", runID, "core", "result.json"), 100)
	assertTampered(t, store.Verify(runID), "Verify")
	task, evidence, result := coreFixtures(t, runID)
	if err := run.WriteCore(task, evidence, result); !errors.Is(err, ErrTampered) {
		t.Fatalf("WriteCore on tampered run: err = %v, want ErrTampered", err)
	}
}
