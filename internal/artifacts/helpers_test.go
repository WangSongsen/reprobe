package artifacts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Fixture artifacts live outside the package so tests exercise the same file
// reading paths a real caller uses. run-dependent fields are patched in place.
const fixtureDir = "../../tests/fixtures/artifacts"

const (
	testTaskID  = "task-01"
	testHash    = "sha256:4127593d0a14fffef65dc42e8f987cd9c7dc21da02959bacc36ed8d9f058c7d9"
	testVersion = "1.0.0"
)

var testReport = []byte("# Retest Report\n\n- Verdict: confirmed\n")

func testKey() Key {
	var key Key
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func otherKey() Key {
	var key Key
	for i := range key {
		key[i] = byte(255 - i)
	}
	return key
}

func openStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	store, err := Open(root, testKey())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return store, root
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

func patchedFixture(t *testing.T, name string, patch map[string]any) []byte {
	t.Helper()
	out, err := patchFixtureBytes(name, patch)
	if err != nil {
		t.Fatalf("patch fixture %s: %v", name, err)
	}
	return out
}

// patchFixtureBytes is the error-returning form of patchedFixture for use
// inside goroutines, where t.Fatalf is forbidden.
func patchFixtureBytes(name string, patch map[string]any) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	for key, value := range patch {
		doc[key] = value
	}
	return json.Marshal(doc)
}

// coreFixtures returns a task/evidence/result triple valid for the given run
// ID and the shared idempotency key (testTaskID/testHash/testVersion).
func coreFixtures(t *testing.T, runID string) (task, evidence, result []byte) {
	t.Helper()
	return coreFixturesVersioned(t, runID, testVersion)
}

// coreFixturesVersioned patches the knowledge version bound into the result,
// so it matches the version of the run's idempotency key.
func coreFixturesVersioned(t *testing.T, runID, knowledgeVersion string) (task, evidence, result []byte) {
	t.Helper()
	task, evidence, result, err := coreFixturesVersionedErr(runID, knowledgeVersion)
	if err != nil {
		t.Fatalf("core fixtures: %v", err)
	}
	return task, evidence, result
}

// coreFixturesVersionedErr is the error-returning form of
// coreFixturesVersioned for use inside goroutines: failures must flow through
// the test's errs channel instead of t.Fatalf.
func coreFixturesVersionedErr(runID, knowledgeVersion string) (task, evidence, result []byte, err error) {
	task, err = os.ReadFile(filepath.Join(fixtureDir, "task.json"))
	if err != nil {
		return nil, nil, nil, err
	}
	evidence, err = patchFixtureBytes("evidence.json", map[string]any{"run_id": runID})
	if err != nil {
		return nil, nil, nil, err
	}
	result, err = patchFixtureBytes("result.json", map[string]any{"run_id": runID, "knowledge_version": knowledgeVersion})
	if err != nil {
		return nil, nil, nil, err
	}
	return task, evidence, result, nil
}

func advisoryFixture(t *testing.T) []byte {
	t.Helper()
	return readFixture(t, "advisory.json")
}

// probeRun drives a fresh run to the probe-complete marker.
func probeRun(t *testing.T, store *Store) (*Run, string) {
	t.Helper()
	run, action, err := store.Begin(testTaskID, testHash, testVersion)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if action != ActionProbe {
		t.Fatalf("Begin action = %v, want ActionProbe", action)
	}
	task, evidence, result := coreFixtures(t, run.ID())
	if err := run.WriteCore(task, evidence, result); err != nil {
		t.Fatalf("WriteCore: %v", err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatalf("MarkProbeComplete: %v", err)
	}
	return run, run.ID()
}

// fullRun drives a fresh run through completion and returns the run plus the
// artifacts root so callers can inspect files on disk.
func fullRun(t *testing.T, store *Store) (*Run, string) {
	t.Helper()
	run, runID := probeRun(t, store)
	if err := run.Finalize(FinalizeOptions{
		Advisory: advisoryFixture(t),
		Report:   testReport,
		Audit:    []byte(`{"log_ref":"octobus-access-42"}`),
	}); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	return run, runID
}

func listRunDirs(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "runs"))
	if err != nil {
		t.Fatalf("ReadDir runs: %v", err)
	}
	var dirs []string
	for _, entry := range entries {
		if entry.IsDir() {
			dirs = append(dirs, entry.Name())
		}
	}
	return dirs
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}
