package artifacts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestOpenRejectsZeroKey(t *testing.T) {
	if _, err := Open(t.TempDir(), Key{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Open with zero key: err = %v, want ErrInvalidInput", err)
	}
}

func TestBeginRejectsInvalidKey(t *testing.T) {
	store, _ := openStore(t)
	cases := []struct {
		name, taskID, hash, version string
	}{
		{"bad task id", "bad id!", testHash, testVersion},
		{"short hash", testTaskID, "sha256:deadbeef", testVersion},
		{"bare hash", testTaskID, "4127593d0a14fffef65dc42e8f987cd9c7dc21da02959bacc36ed8d9f058c7d9", testVersion},
		{"empty version", testTaskID, testHash, ""},
		{"bad version", testTaskID, testHash, "version with space"},
	}
	for _, tc := range cases {
		if _, _, err := store.Begin(tc.taskID, tc.hash, tc.version); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", tc.name, err)
		}
	}
}

func TestHappyPathWritesAllArtifacts(t *testing.T) {
	store, root := openStore(t)
	run, runID := fullRun(t, store)

	if err := store.Verify(runID); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	dir := filepath.Join(root, "runs", runID)
	for _, name := range []string{
		"core/task.json", "core/evidence.json", "core/result.json",
		"core-manifest.json", "probe-complete.json", "completion.json",
		"advisory-staging/advisory.json", "report.md", "audit-manifest.json",
	} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("missing artifact %s: %v", name, err)
		}
	}
	if run.ID() != runID {
		t.Fatalf("run.ID() = %q, want %q", run.ID(), runID)
	}
	// Core files must be byte-identical to what was written.
	if got := mustRead(t, filepath.Join(dir, "core/task.json")); string(got) != string(readFixture(t, "task.json")) {
		t.Errorf("core/task.json differs from written bytes")
	}
}

func TestWriteCoreAllowedAgainBeforeMarker(t *testing.T) {
	store, _ := openStore(t)
	run, _, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	task, evidence, result := coreFixtures(t, run.ID())
	if err := run.WriteCore(task, evidence, result); err != nil {
		t.Fatalf("first WriteCore: %v", err)
	}
	if err := run.WriteCore(task, evidence, result); err != nil {
		t.Fatalf("second WriteCore before marker: %v", err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatalf("MarkProbeComplete: %v", err)
	}
}

func TestRunIDsUniqueAcrossBegins(t *testing.T) {
	store, _ := openStore(t)
	seen := map[string]bool{}
	for i := range 5 {
		run, _, err := store.Begin(testTaskID, testHash, fmt.Sprintf("1.0.%d", i))
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		if seen[run.ID()] {
			t.Fatalf("duplicate run id %q", run.ID())
		}
		seen[run.ID()] = true
	}
}

func TestRetryAfterCompletionReusesResultDeterministically(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	coreBefore := map[string][]byte{
		"task":     mustRead(t, filepath.Join(root, "runs", runID, "core/task.json")),
		"evidence": mustRead(t, filepath.Join(root, "runs", runID, "core/evidence.json")),
		"result":   mustRead(t, filepath.Join(root, "runs", runID, "core/result.json")),
	}

	run, action, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("retry Begin: %v", err)
	}
	if action != ActionReuse {
		t.Fatalf("retry action = %v, want ActionReuse", action)
	}
	if run.ID() != runID {
		t.Fatalf("retry run id = %q, want same run %q", run.ID(), runID)
	}
	coreAfter := map[string][]byte{
		"task":     mustRead(t, filepath.Join(root, "runs", runID, "core/task.json")),
		"evidence": mustRead(t, filepath.Join(root, "runs", runID, "core/evidence.json")),
		"result":   mustRead(t, filepath.Join(root, "runs", runID, "core/result.json")),
	}
	for name, before := range coreBefore {
		if string(before) != string(coreAfter[name]) {
			t.Errorf("core/%s changed across retry: silent overwrite", name)
		}
	}
	if dirs := listRunDirs(t, root); len(dirs) != 1 {
		t.Fatalf("retry created extra run dirs: %v", dirs)
	}
}

func TestRetryWithDifferentKeyCreatesNewRun(t *testing.T) {
	store, _ := openStore(t)
	_, runID := fullRun(t, store)

	run, action, err := store.Begin(testTaskID, testHash, "2.0.0")
	if err != nil {
		t.Fatalf("Begin with new knowledge version: %v", err)
	}
	if action != ActionProbe {
		t.Fatalf("action = %v, want ActionProbe", action)
	}
	if run.ID() == runID {
		t.Fatalf("new key must produce a new run id, got same %q", runID)
	}
	// The old completed run must remain untouched and verifiable.
	if err := store.Verify(runID); err != nil {
		t.Fatalf("old run no longer verifies: %v", err)
	}
}

// Crash window 1: crash before the core rename. Only temp files exist; they
// must be ignored and the run must be treated as incomplete, never tampered.
func TestCrashBeforeCoreRenameLeftoverTempIgnored(t *testing.T) {
	store, root := openStore(t)
	run, _, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	dir := filepath.Join(root, "runs", run.ID())
	// Simulate torn writes: temp files in core/ and in the run root.
	if err := os.WriteFile(filepath.Join(dir, "core", ".tmp-partial"), []byte(`{"schema_version":`), 0o600); err != nil {
		t.Fatalf("seed tmp core file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".tmp-orphan"), []byte("junk"), 0o600); err != nil {
		t.Fatalf("seed tmp root file: %v", err)
	}

	// Temp files must be ignored, not treated as unknown files: incomplete, not tampered.
	err = store.Verify(run.ID())
	if !errors.Is(err, ErrIncomplete) || errors.Is(err, ErrTampered) {
		t.Fatalf("Verify on tmp-only run: err = %v, want ErrIncomplete (not ErrTampered)", err)
	}

	// Retry: the crashed run is marked incomplete and a fresh run is created.
	next, action, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("retry Begin: %v", err)
	}
	if action != ActionProbe || next.ID() == run.ID() {
		t.Fatalf("retry: action=%v id=%q, want fresh ActionProbe run", action, next.ID())
	}
	if _, err := os.Stat(filepath.Join(dir, "incomplete.json")); err != nil {
		t.Fatalf("crashed run not marked incomplete: %v", err)
	}
}

// Temp files left by a torn write are ignored even next to a valid manifest:
// they are never treated as unknown content.
func TestLeftoverTempInCoreIgnoredAfterValidManifest(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	coreDir := filepath.Join(root, "runs", runID, "core")
	if err := os.WriteFile(filepath.Join(coreDir, ".tmp-leftover"), []byte("partial"), 0o600); err != nil {
		t.Fatalf("seed tmp: %v", err)
	}
	if err := store.Verify(runID); err != nil {
		t.Fatalf("Verify with tmp leftover: err = %v, want nil", err)
	}
}

// Crash window 2: crash after core written but before probe-complete. The old
// run is never continued; retry creates a new run and marks the old incomplete.
func TestCrashAfterCoreBeforeProbeCompleteNewRunOldMarkedIncomplete(t *testing.T) {
	store, root := openStore(t)
	run, _ := probeRunPre(t, store) // core written, no marker

	next, action, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("retry Begin: %v", err)
	}
	if action != ActionProbe {
		t.Fatalf("retry action = %v, want ActionProbe", action)
	}
	if next.ID() == run.ID() {
		t.Fatalf("retry must not continue the marker-less run %q", run.ID())
	}
	oldDir := filepath.Join(root, "runs", run.ID())
	if _, err := os.Stat(filepath.Join(oldDir, "incomplete.json")); err != nil {
		t.Fatalf("old run not marked incomplete: %v", err)
	}
	// Old core files are preserved for forensics.
	if _, err := os.Stat(filepath.Join(oldDir, "core", "task.json")); err != nil {
		t.Fatalf("old core not preserved: %v", err)
	}
	// The abandoned run handle must refuse further writes.
	task, evidence, result := coreFixtures(t, run.ID())
	if err := run.WriteCore(task, evidence, result); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("old handle WriteCore: err = %v, want ErrIncomplete", err)
	}
}

// Crash window 3: crash after probe-complete. Retry resumes the same run for
// derived steps only; it must never re-authenticate the target.
func TestCrashAfterProbeCompleteResumeSameRunNoSecondAuth(t *testing.T) {
	store, root := openStore(t)
	run, runID := probeRun(t, store)

	resumed, action, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("resume Begin: %v", err)
	}
	if action != ActionResume {
		t.Fatalf("resume action = %v, want ActionResume", action)
	}
	if resumed.ID() != runID {
		t.Fatalf("resume run id = %q, want same run %q", resumed.ID(), runID)
	}
	// Re-authentication is forbidden: core can never be rewritten after the marker.
	task, evidence, result := coreFixtures(t, runID)
	if err := resumed.WriteCore(task, evidence, result); !errors.Is(err, ErrProbeComplete) {
		t.Fatalf("WriteCore after probe-complete: err = %v, want ErrProbeComplete", err)
	}
	if err := run.WriteCore(task, evidence, result); !errors.Is(err, ErrProbeComplete) {
		t.Fatalf("old handle WriteCore after probe-complete: err = %v, want ErrProbeComplete", err)
	}
	if dirs := listRunDirs(t, root); len(dirs) != 1 {
		t.Fatalf("resume created extra run dirs: %v", dirs)
	}
	// The marker survived byte-for-byte with the original run id.
	marker := mustRead(t, filepath.Join(root, "runs", runID, "probe-complete.json"))
	var parsed probeCompleteMarker
	if err := decodeStrict(marker, &parsed); err != nil {
		t.Fatalf("marker parse: %v", err)
	}
	if parsed.RunID != runID {
		t.Fatalf("marker run id = %q, want %q", parsed.RunID, runID)
	}
}

func TestMarkProbeCompleteIdempotent(t *testing.T) {
	store, root := openStore(t)
	run, runID := probeRun(t, store)
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatalf("second MarkProbeComplete: %v", err)
	}
	markerPath := filepath.Join(root, "runs", runID, "probe-complete.json")
	marker := mustRead(t, markerPath)
	var parsed probeCompleteMarker
	if err := decodeStrict(marker, &parsed); err != nil {
		t.Fatalf("marker parse: %v", err)
	}
	manifestHash, err := store.manifestHashOnDisk(runID)
	if err != nil {
		t.Fatalf("manifestHashOnDisk: %v", err)
	}
	if want := fingerprintMarker(testKey(), runID, manifestHash); parsed.Fingerprint != want {
		t.Fatalf("marker fingerprint = %q, want %q", parsed.Fingerprint, want)
	}
	if err := store.Verify(runID); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestFinalizeRequiresProbeComplete(t *testing.T) {
	store, root := openStore(t)
	run, runID := storeBegin(t, store)
	task, evidence, result := coreFixtures(t, runID)
	if err := run.WriteCore(task, evidence, result); err != nil {
		t.Fatalf("WriteCore: %v", err)
	}
	err := run.Finalize(FinalizeOptions{})
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("Finalize before marker: err = %v, want ErrIncomplete", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "runs", runID, "completion.json")); statErr == nil {
		t.Fatal("Finalize before marker must not create completion.json")
	}
}

// TestConcurrentBeginSameKeySingleCurrentRun races independent Store instances
// (separate in-process mutexes) on one idempotency key, so the in-process mutex
// cannot hide cross-instance races: the exclusive index creation and the
// per-key replacement lock are the linearization points. Exactly one run may
// stay current; the index must account for every created run and every other
// run must be marked incomplete.
func TestConcurrentBeginSameKeySingleCurrentRun(t *testing.T) {
	root := t.TempDir()
	const workers = 16
	stores := make([]*Store, workers)
	for i := range stores {
		store, err := Open(root, testKey())
		if err != nil {
			t.Fatalf("Open store %d: %v", i, err)
		}
		stores[i] = store
	}
	ids := make(chan string, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			run, action, err := stores[i].Begin(testTaskID, testHash, testVersion)
			if err != nil {
				errs <- fmt.Errorf("store %d: %w", i, err)
				return
			}
			if action != ActionProbe {
				errs <- fmt.Errorf("store %d: action = %v, want ActionProbe", i, action)
				return
			}
			ids <- run.ID()
		}(i)
	}
	wg.Wait()
	close(ids)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Begin: %v", err)
	}
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	if len(seen) != workers {
		t.Fatalf("got %d distinct run ids, want %d", len(seen), workers)
	}
	// Exactly one current run: the index points at it and accounts for every
	// created run (a missing entry means a lost update dropped the run).
	index := mustReadIndex(t, stores[0])
	if !seen[index.CurrentRunID] {
		t.Fatalf("index current run %q not among created runs", index.CurrentRunID)
	}
	for id := range seen {
		if !containsRun(index.Runs, id) {
			t.Fatalf("created run %s missing from index.Runs (lost update): %v", id, index.Runs)
		}
	}
	incompleteCount := 0
	for _, id := range index.Runs {
		if _, err := os.Stat(filepath.Join(root, "runs", id)); err != nil {
			t.Fatalf("run dir %s missing: %v", id, err)
		}
		if id == index.CurrentRunID {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, "runs", id, "incomplete.json")); err != nil {
			t.Fatalf("non-current run %s not marked incomplete: %v", id, err)
		}
		incompleteCount++
	}
	if incompleteCount != workers-1 {
		t.Fatalf("incomplete markers = %d, want %d", incompleteCount, workers-1)
	}
}

func containsRun(runs []string, id string) bool {
	for _, run := range runs {
		if run == id {
			return true
		}
	}
	return false
}

func TestConcurrentFullRunsDistinctKeys(t *testing.T) {
	store, _ := openStore(t)
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			version := fmt.Sprintf("1.0.%d", i)
			run, action, err := store.Begin(testTaskID, testHash, version)
			if err != nil {
				errs <- err
				return
			}
			if action != ActionProbe {
				errs <- fmt.Errorf("action = %v", action)
				return
			}
			// Fixtures are prepared through the error-returning helper:
			// t.Fatalf must never run inside a goroutine.
			task, evidence, result, err := coreFixturesVersionedErr(run.ID(), version)
			if err != nil {
				errs <- fmt.Errorf("fixtures for version %s: %w", version, err)
				return
			}
			if err := run.WriteCore(task, evidence, result); err != nil {
				errs <- err
				return
			}
			if err := run.MarkProbeComplete(); err != nil {
				errs <- err
				return
			}
			if err := run.Finalize(FinalizeOptions{Report: testReport}); err != nil {
				errs <- err
				return
			}
			if err := store.Verify(run.ID()); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent full run: %v", err)
	}
}

// probeRunPre writes core without the probe-complete marker (crash window 2 helper).
func probeRunPre(t *testing.T, store *Store) (*Run, string) {
	t.Helper()
	run, _, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	task, evidence, result := coreFixtures(t, run.ID())
	if err := run.WriteCore(task, evidence, result); err != nil {
		t.Fatalf("WriteCore: %v", err)
	}
	return run, run.ID()
}

func storeBegin(t *testing.T, store *Store) (*Run, string) {
	t.Helper()
	run, action, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if action != ActionProbe {
		t.Fatalf("Begin action = %v, want ActionProbe", action)
	}
	return run, run.ID()
}

func mustReadIndex(t *testing.T, store *Store) idempotencyIndex {
	t.Helper()
	index, err := store.readIndex(store.indexPathFor(testTaskID, testHash, testVersion))
	if err != nil {
		t.Fatalf("readIndex: %v", err)
	}
	return index
}

// markerExists must fail closed: only os.IsNotExist is swallowed, any other
// stat error (here ENOTDIR from a run path that is a file) surfaces instead
// of silently reporting "marker absent" and letting callers rewrite the run.
func TestMarkerExistsSurfacesStatErrors(t *testing.T) {
	store, root := openStore(t)
	if err := os.WriteFile(filepath.Join(root, "runs", "run-badpath"), []byte("x"), 0o600); err != nil {
		t.Fatalf("plant file at run path: %v", err)
	}
	exists, err := store.markerExists("run-badpath", tamperedName)
	if err == nil {
		t.Fatal("markerExists: err = nil, want the stat error surfaced")
	}
	if exists {
		t.Fatal("markerExists: exists = true on a stat error, want false")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatal("markerExists: err must not masquerade as not-exist")
	}
	// The propagation is observable end-to-end: Verify returns the stat
	// error instead of misjudging the run.
	if err := store.Verify("run-badpath"); err == nil {
		t.Fatal("Verify: err = nil, want the stat error propagated")
	}
}
