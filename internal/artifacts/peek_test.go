package artifacts

import (
	"errors"
	"os"
	"testing"
)

// TestPeekStates walks the run lifecycle through read-only Peek observations.
func TestPeekStates(t *testing.T) {
	t.Parallel()
	store, _ := openStore(t)

	if state, runID, err := store.Peek(testTaskID, testHash, testVersion); err != nil || state != PeekNone || runID != "" {
		t.Fatalf("Peek before Begin = (%v, %q, %v), want (PeekNone, \"\", nil)", state, runID, err)
	}

	run, runID := storeBegin(t, store)
	if state, got, err := store.Peek(testTaskID, testHash, testVersion); err != nil || state != PeekPending || got != runID {
		t.Fatalf("Peek after Begin = (%v, %q, %v), want (PeekPending, %q, nil)", state, got, err, runID)
	}

	task, evidence, result := coreFixtures(t, run.ID())
	if err := run.WriteCore(task, evidence, result); err != nil {
		t.Fatal(err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatal(err)
	}
	if state, got, err := store.Peek(testTaskID, testHash, testVersion); err != nil || state != PeekProbeComplete || got != runID {
		t.Fatalf("Peek after marker = (%v, %q, %v), want (PeekProbeComplete, %q, nil)", state, got, err, runID)
	}

	if err := run.Finalize(FinalizeOptions{Advisory: advisoryFixture(t), Report: testReport, Audit: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if state, got, err := store.Peek(testTaskID, testHash, testVersion); err != nil || state != PeekCompleted || got != runID {
		t.Fatalf("Peek after finalize = (%v, %q, %v), want (PeekCompleted, %q, nil)", state, got, err, runID)
	}
}

// TestTaskIDAccessor returns the manifest task id for a verified run and
// rejects invalid ids and unknown runs (dispatcher lease cross-check seam).
func TestTaskIDAccessor(t *testing.T) {
	t.Parallel()
	store, _ := openStore(t)
	_, runID := probeRun(t, store)
	if got, err := store.TaskID(runID); err != nil || got != testTaskID {
		t.Fatalf("TaskID = (%q, %v), want (%q, nil)", got, err, testTaskID)
	}
	if _, err := store.TaskID("../etc"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("TaskID invalid id = %v, want ErrInvalidInput", err)
	}
	if _, err := store.TaskID("run-00000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("TaskID on missing run succeeded")
	}
}

// TestPeekNeverCreates ensures Peek is strictly read-only: a missing index
// must not materialize a run directory.
func TestPeekNeverCreates(t *testing.T) {
	t.Parallel()
	store, root := openStore(t)
	if _, _, err := store.Peek(testTaskID, testHash, testVersion); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root + "/runs")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("Peek created %d run directories, want 0", len(entries))
	}
}

// TestPeekTamperedFailsClosed verifies a tampered core surfaces as ErrTampered
// instead of a reusable state.
func TestPeekTamperedFailsClosed(t *testing.T) {
	t.Parallel()
	store, _ := openStore(t)
	_, runID := probeRun(t, store)
	orig := flipByte(t, store.runDir(runID)+"/core/evidence.json", 12)
	defer restoreByte(t, store.runDir(runID)+"/core/evidence.json", 12, orig)
	if _, _, err := store.Peek(testTaskID, testHash, testVersion); !errors.Is(err, ErrTampered) {
		t.Fatalf("Peek tampered = %v, want ErrTampered", err)
	}
}

// TestPeekInvalidKey rejects malformed idempotency keys without touching disk.
func TestPeekInvalidKey(t *testing.T) {
	t.Parallel()
	store, _ := openStore(t)
	if _, _, err := store.Peek("../task", "sha256:00", "v"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Peek invalid key = %v, want ErrInvalidInput", err)
	}
}

// TestStageAdvisoryGuards verifies staging constraints: only between
// probe-complete and completion, JSON-only, bounded size.
func TestStageAdvisoryGuards(t *testing.T) {
	t.Parallel()
	store, _ := openStore(t)
	run, _ := storeBegin(t, store)
	if err := run.StageAdvisory(advisoryFixture(t)); err == nil {
		t.Fatal("StageAdvisory before probe-complete succeeded, want error")
	}
	task, evidence, result := coreFixtures(t, run.ID())
	if err := run.WriteCore(task, evidence, result); err != nil {
		t.Fatal(err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatal(err)
	}
	if err := run.StageAdvisory([]byte("not json")); err == nil {
		t.Fatal("StageAdvisory accepted invalid JSON")
	}
	big := make([]byte, 128<<10)
	big[0] = '{'
	if err := run.StageAdvisory(big); err == nil {
		t.Fatal("StageAdvisory accepted oversized payload")
	}
	if err := run.StageAdvisory(advisoryFixture(t)); err != nil {
		t.Fatal(err)
	}
	present, err := store.HasAdvisory(run.ID())
	if err != nil || !present {
		t.Fatalf("HasAdvisory after staging = (%v, %v), want (true, nil)", present, err)
	}
	// Finalize without opts.Advisory must preserve the staged advisory and
	// record its presence from disk, not report a marker mismatch.
	if err := run.Finalize(FinalizeOptions{Report: testReport, Audit: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if err := store.Verify(run.ID()); err != nil {
		t.Fatalf("Verify after staged-advisory finalize: %v", err)
	}
	if err := run.StageAdvisory(advisoryFixture(t)); err == nil {
		t.Fatal("StageAdvisory after completion succeeded, want error")
	}
}

// TestHasAdvisoryUnknownRun fails closed on non-identifier run ids.
func TestHasAdvisoryUnknownRun(t *testing.T) {
	t.Parallel()
	store, _ := openStore(t)
	if _, err := store.HasAdvisory("../run"); err == nil {
		t.Fatal("HasAdvisory accepted a traversal id")
	}
	if present, err := store.HasAdvisory("run-absent"); err != nil || present {
		t.Fatalf("HasAdvisory absent = (%v, %v), want (false, nil)", present, err)
	}
}
