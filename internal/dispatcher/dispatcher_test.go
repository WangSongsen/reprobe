package dispatcher

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/domain"
)

const testVersion = "1.0.0"

// newEnv prepares an isolated task tree plus artifact store and returns the
// dispatcher along with the roots callers need to plant fixtures.
func newEnv(t *testing.T) (*Dispatcher, string, string, *artifacts.Store) {
	t.Helper()
	root := t.TempDir()
	tasksRoot := filepath.Join(root, "tasks")
	for _, d := range []string{"inbox", "processing", "done", "failed"} {
		if err := os.MkdirAll(filepath.Join(tasksRoot, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	artifactsRoot := filepath.Join(root, "artifacts")
	store, err := artifacts.Open(artifactsRoot, testKey())
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{
		TasksDir:         tasksRoot,
		StateDir:         filepath.Join(artifactsRoot, "state"),
		Store:            store,
		KnowledgeVersion: testVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, tasksRoot, artifactsRoot, store
}

func testKey() artifacts.Key {
	var key artifacts.Key
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// taskFixture builds a valid task JSON with the given identity and enqueue
// timestamp, derived from the shared domain fixture.
func taskFixture(t *testing.T, taskID, createdAt string) []byte {
	t.Helper()
	return fixtureBytes(t, "task.json", map[string]any{"task_id": taskID, "created_at": createdAt})
}

// fixtureBytes reads tests/fixtures/domain/<name> and patches top-level keys.
func fixtureBytes(t *testing.T, name string, patch map[string]any) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "domain", name))
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	maps.Copy(obj, patch)
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// keyFor derives the idempotency key pieces from task bytes.
func keyFor(t *testing.T, task []byte) (taskID, hash string) {
	t.Helper()
	obj, err := domain.ParseRetestTask(task)
	if err != nil {
		t.Fatal(err)
	}
	_, hash, err = domain.NormalizeTask(obj)
	if err != nil {
		t.Fatal(err)
	}
	return obj.TaskID, hash
}

// evidenceFor builds a bundle fixture bound to the run id.
func evidenceFor(t *testing.T, runID string) []byte {
	t.Helper()
	return fixtureBytes(t, "evidence.json", map[string]any{"run_id": runID})
}

// resultFor builds a result fixture bound to the run id and normalized hash.
func resultFor(t *testing.T, runID, hash string) []byte {
	t.Helper()
	return fixtureBytes(t, "result.json", map[string]any{"run_id": runID, "normalized_task_hash": hash})
}

// completedRunForTask drives a fresh run for the task through finalize.
func completedRunForTask(t *testing.T, store *artifacts.Store, task []byte) (taskID, runID string) {
	t.Helper()
	taskID, hash := keyFor(t, task)
	run, action, err := store.Begin(taskID, hash, testVersion)
	if err != nil || action != artifacts.ActionProbe {
		t.Fatalf("Begin = (%v, %v), want ActionProbe", action, err)
	}
	if err := run.WriteCore(task, evidenceFor(t, run.ID()), resultFor(t, run.ID(), hash)); err != nil {
		t.Fatal(err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatal(err)
	}
	if err := run.Finalize(artifacts.FinalizeOptions{Report: []byte("report"), Audit: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	return taskID, run.ID()
}

// probeCompleteRunForTask drives a run to the probe-complete marker only.
func probeCompleteRunForTask(t *testing.T, store *artifacts.Store, task []byte) (taskID, runID string) {
	t.Helper()
	taskID, hash := keyFor(t, task)
	run, action, err := store.Begin(taskID, hash, testVersion)
	if err != nil || action != artifacts.ActionProbe {
		t.Fatalf("Begin = (%v, %v), want ActionProbe", action, err)
	}
	if err := run.WriteCore(task, evidenceFor(t, run.ID()), resultFor(t, run.ID(), hash)); err != nil {
		t.Fatal(err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatal(err)
	}
	return taskID, run.ID()
}

// stageAdvisoryFor stages a minimal advisory on the probe-complete run of
// task: Begin must resume (not probe) the existing run before staging.
func stageAdvisoryFor(t *testing.T, store *artifacts.Store, task []byte) {
	t.Helper()
	taskID, hash := keyFor(t, task)
	run, action, err := store.Begin(taskID, hash, testVersion)
	if err != nil || action != artifacts.ActionResume {
		t.Fatalf("Begin for staging = (%v, %v), want ActionResume", action, err)
	}
	if err := run.StageAdvisory([]byte(`{"summary":"ok"}`)); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNextEmptyQueueNoop(t *testing.T) {
	t.Parallel()
	d, _, _, _ := newEnv(t)
	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionNoop || dec.TaskHandle != "" || dec.RunID != "" {
		t.Fatalf("empty queue decision = %+v, want noop with no references", dec)
	}
}

func TestNextFIFOOrder(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, _ := newEnv(t)
	// Written in reverse order; mtime of the newest task is bumped to the
	// future so mtime ordering would pick it. created_at must win.
	writeFile(t, filepath.Join(tasksRoot, "inbox", "c.json"), taskFixture(t, "task-c", "2026-12-15T08:00:03Z"))
	writeFile(t, filepath.Join(tasksRoot, "inbox", "b.json"), taskFixture(t, "task-b", "2026-12-15T08:00:02Z"))
	writeFile(t, filepath.Join(tasksRoot, "inbox", "a.json"), taskFixture(t, "task-a", "2026-12-15T08:00:01Z"))
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(tasksRoot, "inbox", "c.json"), future, future); err != nil {
		t.Fatal(err)
	}

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionRunAgent || dec.TaskHandle != "task-a" {
		t.Fatalf("FIFO decision = %+v, want run_agent for task-a", dec)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "processing", "task-a.json")); err != nil {
		t.Fatalf("claimed task not in processing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "inbox", "a.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("claimed task still in inbox: %v", err)
	}

	// The probe lease from the first claim is still held: dispatch must not
	// claim a second task while a probe could be in flight.
	dec, err = d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionBusy {
		t.Fatalf("second claim with held lease = %+v, want busy", dec)
	}
}

// TestNextReclaimsStaleLeaseAfterProbeComplete covers the crash window
// between MarkProbeComplete and lease release (design §11.2.2).
func TestNextReclaimsStaleLeaseAfterProbeComplete(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), task)

	dec, err := d.Next(t.Context())
	if err != nil || dec.Action != ActionRunAgent {
		t.Fatalf("claim = %+v, %v", dec, err)
	}
	taskID, hash := keyFor(t, task)
	run, action, err := store.Begin(taskID, hash, testVersion)
	if err != nil || action != artifacts.ActionProbe {
		t.Fatalf("Begin = (%v, %v)", action, err)
	}
	if err := run.WriteCore(task, evidenceFor(t, run.ID()), resultFor(t, run.ID(), hash)); err != nil {
		t.Fatal(err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatal(err)
	}
	if err := d.AttachRunOwner(run.ID()); err != nil {
		t.Fatal(err)
	}
	// Crash: the lease is never released. The next round must reclaim it and
	// route the probe-complete task to the advisory resume path (no advisory
	// was staged, so the model is still required).
	dec, err = d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionResumeAdvisory || dec.RunID != run.ID() || dec.TaskHandle != "task-01" {
		t.Fatalf("after stale-lease reclaim = %+v, want resume_advisory for %s", dec, run.ID())
	}
	events, err := os.ReadFile(filepath.Join(d.cfg.StateDir, "lease-events.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(events), "stale_after_probe") {
		t.Fatalf("lease events missing stale_after_probe: %s", events)
	}
}

// TestNextOwnerlessLeaseFailsClosed covers the crash window between lease
// creation and the inbox→processing claim (design §11.2.3): automatic
// recovery is forbidden and manual intervention is required.
func TestNextOwnerlessLeaseFailsClosed(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, _ := newEnv(t)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), taskFixture(t, "task-01", "2026-12-15T08:00:00Z"))
	leasePath := filepath.Join(d.cfg.StateDir, "probe-lease.json")
	writeFile(t, leasePath, []byte(`{"schema_version":"reprobe.probe-lease.v1","task_owner":"","run_owner":"","claimed_at":"2026-12-15T08:00:00Z"}`))

	for i := range 2 {
		dec, err := d.Next(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if dec.Action != ActionBusy {
			t.Fatalf("ownerless lease round %d = %+v, want busy", i, dec)
		}
	}
	if _, err := os.Stat(leasePath); err != nil {
		t.Fatalf("ownerless lease was auto-removed: %v", err)
	}
}

// TestNextMalformedInboxQuarantined isolates bypass files without ever
// issuing a model-facing action for them.
func TestNextMalformedInboxQuarantined(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, _ := newEnv(t)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "broken.json"), []byte(`{"schema_version":"reprobe.task.v1","task_id":"broken","target":{"host":"rtsp-weak-internal"}}`))
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), taskFixture(t, "task-01", "2026-12-15T08:00:00Z"))

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionRunAgent || dec.TaskHandle != "task-01" {
		t.Fatalf("decision = %+v, want run_agent for task-01", dec)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "inbox", "broken.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("malformed file still in inbox: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "failed", "broken.json")); err != nil {
		t.Fatalf("malformed file not quarantined: %v", err)
	}
	reason, err := os.ReadFile(filepath.Join(tasksRoot, "failed", "broken.json.reason.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(reason), "rtsp-weak-internal") {
		t.Fatalf("quarantine reason leaked raw task content: %s", reason)
	}
}

// TestNextProcessingPendingRetryProbe retries a claimed task whose probe
// never completed: a new run must be created (NFR-007) and the task stays
// in processing.
func TestNextProcessingPendingRetryProbe(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, hash := keyFor(t, task)
	if _, _, err := store.Begin(taskID, hash, testVersion); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(tasksRoot, "processing", "task-01.json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionRunAgent || dec.TaskHandle != "task-01" {
		t.Fatalf("pending processing task = %+v, want run_agent for task-01", dec)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "processing", "task-01.json")); err != nil {
		t.Fatalf("pending task moved unexpectedly: %v", err)
	}
	if _, err := os.Stat(filepath.Join(d.cfg.StateDir, "probe-lease.json")); err != nil {
		t.Fatalf("lease not taken for retry: %v", err)
	}
}

// TestNextProcessingCompletedArchived moves finished tasks to done and keeps
// dispatching without model calls.
func TestNextProcessingCompletedArchived(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, _ := completedRunForTask(t, store, task)
	writeFile(t, filepath.Join(tasksRoot, "processing", taskID+".json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionArchiveDone || dec.TaskHandle != taskID {
		t.Fatalf("decision = %+v, want archive_done for %s", dec, taskID)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "done", taskID+".json")); err != nil {
		t.Fatalf("completed task not archived: %v", err)
	}
	dec, err = d.Next(t.Context())
	if err != nil || dec.Action != ActionNoop {
		t.Fatalf("after archive = %+v, %v, want noop", dec, err)
	}
}

// TestNextProcessingProbeCompleteNeedsAdvisory routes probe-complete runs
// without a staged advisory to the model.
func TestNextProcessingProbeCompleteNeedsAdvisory(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, runID := probeCompleteRunForTask(t, store, task)
	writeFile(t, filepath.Join(tasksRoot, "processing", taskID+".json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionResumeAdvisory || dec.RunID != runID {
		t.Fatalf("probe-complete without advisory = %+v, want resume_advisory for %s", dec, runID)
	}
}

// TestNextProcessingAdvisoryStagedNoModel routes probe-complete runs with a
// staged advisory to the no-model finalize path.
func TestNextProcessingAdvisoryStagedNoModel(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, runID := probeCompleteRunForTask(t, store, task)
	stageAdvisoryFor(t, store, task)
	writeFile(t, filepath.Join(tasksRoot, "processing", taskID+".json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionFinalizeWithoutModel || dec.RunID != runID {
		t.Fatalf("probe-complete with advisory = %+v, want finalize_without_model for %s", dec, runID)
	}
}

// TestNextProcessingTamperedFailed fails closed on integrity violations
// without moving or repairing anything.
func TestNextProcessingTamperedFailed(t *testing.T) {
	t.Parallel()
	d, tasksRoot, artifactsRoot, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, runID := probeCompleteRunForTask(t, store, task)
	writeFile(t, filepath.Join(tasksRoot, "processing", taskID+".json"), task)
	core, err := os.ReadFile(filepath.Join(artifactsRoot, "runs", runID, "core", "evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	core[12] ^= 0xff
	if err := os.WriteFile(filepath.Join(artifactsRoot, "runs", runID, "core", "evidence.json"), core, 0o644); err != nil {
		t.Fatal(err)
	}

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionFailed {
		t.Fatalf("tampered run decision = %+v, want failed", dec)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "processing", taskID+".json")); err != nil {
		t.Fatalf("tampered task was moved automatically: %v", err)
	}
}

// TestDecisionOmitsTargetData proves the decision payload never carries
// target addresses or credential references into the model-facing trigger.
func TestDecisionOmitsTargetData(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, _ := newEnv(t)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), taskFixture(t, "task-01", "2026-12-15T08:00:00Z"))
	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(dec)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"lab-fixture", "8554", "/stream", "ref-01", "rtsp_weak_credential"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("decision payload leaks %q: %s", forbidden, raw)
		}
	}
}

// TestNextFIFOLexicographicTieBreak pins the created_at tie-break: equal
// timestamps fall back to task_id lexicographic order (design §11.2).
func TestNextFIFOLexicographicTieBreak(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, _ := newEnv(t)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "b.json"), taskFixture(t, "task-b", "2026-12-15T08:00:00Z"))
	writeFile(t, filepath.Join(tasksRoot, "inbox", "a.json"), taskFixture(t, "task-a", "2026-12-15T08:00:00Z"))

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionRunAgent || dec.TaskHandle != "task-a" {
		t.Fatalf("tie-break decision = %+v, want run_agent for task-a", dec)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "processing", "task-a.json")); err != nil {
		t.Fatalf("tie-break winner not claimed into processing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "inbox", "b.json")); err != nil {
		t.Fatalf("tie-break loser moved unexpectedly: %v", err)
	}
}

// TestNextOwnerMismatchFailsClosed covers design §11.2.3: a lease whose run
// owner belongs to a different task than its task owner must stay busy and
// fail closed. Reclaiming it would license a second probe.
func TestNextOwnerMismatchFailsClosed(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	// The lease claims task-a, but its run owner names a probe-complete run
	// that belongs to task-b.
	taskB := taskFixture(t, "task-b", "2026-12-15T08:00:01Z")
	taskIDB, hashB := keyFor(t, taskB)
	run, action, err := store.Begin(taskIDB, hashB, testVersion)
	if err != nil || action != artifacts.ActionProbe {
		t.Fatalf("Begin = (%v, %v), want ActionProbe", action, err)
	}
	resultB := fixtureBytes(t, "result.json", map[string]any{"run_id": run.ID(), "normalized_task_hash": hashB, "task_id": "task-b"})
	if err := run.WriteCore(taskB, evidenceFor(t, run.ID()), resultB); err != nil {
		t.Fatal(err)
	}
	if err := run.MarkProbeComplete(); err != nil {
		t.Fatal(err)
	}
	runID := run.ID()
	leasePath := filepath.Join(d.cfg.StateDir, "probe-lease.json")
	writeFile(t, leasePath, []byte(`{"schema_version":"reprobe.probe-lease.v1","task_owner":"task-a","run_owner":"`+runID+`","claimed_at":"2026-12-15T08:00:00Z"}`))
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-a.json"), taskFixture(t, "task-a", "2026-12-15T08:00:00Z"))

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionBusy {
		t.Fatalf("owner-mismatched lease decision = %+v, want busy", dec)
	}
	// The wire contract: operators need to distinguish the mismatch from a
	// probe in flight, so the reason code pins the fail-closed class.
	if dec.ReasonCode != "lease_owner_mismatch" {
		t.Fatalf("owner mismatch reason = %q, want lease_owner_mismatch", dec.ReasonCode)
	}
	if _, err := os.Stat(leasePath); err != nil {
		t.Fatalf("owner-mismatched lease was auto-removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "inbox", "task-a.json")); err != nil {
		t.Fatalf("inbox task claimed despite owner mismatch: %v", err)
	}
	events, err := os.ReadFile(filepath.Join(d.cfg.StateDir, "lease-events.ndjson"))
	if err == nil && strings.Contains(string(events), "stale_after_probe") {
		t.Fatalf("owner mismatch emitted stale_after_probe: %s", events)
	}
}

// TestNextInboxCompletedReenqueueArchived covers design §11.2.4/§11.2.5: a
// re-enqueued task whose run already completed must be archived for reuse —
// never re-run through a model or a fresh probe (no duplicate spend).
func TestNextInboxCompletedReenqueueArchived(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, _ := completedRunForTask(t, store, task)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionArchiveDone || dec.TaskHandle != taskID {
		t.Fatalf("re-enqueued completed task = %+v, want archive_done for %s", dec, taskID)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "done", "task-01.json")); err != nil {
		t.Fatalf("re-enqueued completed task not archived: %v", err)
	}
	if _, err := os.Stat(filepath.Join(d.cfg.StateDir, "probe-lease.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("completed re-enqueue took a probe lease: %v", err)
	}
	dec, err = d.Next(t.Context())
	if err != nil || dec.Action != ActionNoop {
		t.Fatalf("after archive = %+v, %v, want noop", dec, err)
	}
}

// TestNextInboxProbeCompleteResumes routes a re-enqueued task whose run
// reached probe-complete back to the advisory path without re-authenticating
// the target (design §11.2.4/§11.2.5).
func TestNextInboxProbeCompleteResumes(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, runID := probeCompleteRunForTask(t, store, task)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionResumeAdvisory || dec.RunID != runID || dec.TaskHandle != taskID {
		t.Fatalf("re-enqueued probe-complete task = %+v, want resume_advisory for %s", dec, runID)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "processing", taskID+".json")); err != nil {
		t.Fatalf("probe-complete re-enqueue not claimed into processing: %v", err)
	}
}

// TestNextInboxProbeCompleteAdvisoryStaged routes a re-enqueued probe-complete
// task with a staged advisory to the no-model finalize path.
func TestNextInboxProbeCompleteAdvisoryStaged(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, runID := probeCompleteRunForTask(t, store, task)
	stageAdvisoryFor(t, store, task)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionFinalizeWithoutModel || dec.RunID != runID || dec.TaskHandle != taskID {
		t.Fatalf("re-enqueued probe-complete with advisory = %+v, want finalize_without_model for %s", dec, runID)
	}
}

// TestNextMalformedLeaseFailsClosed covers the LeaseInvalid fail-closed
// branch: an unreadable or schema-invalid lease stays busy and is never
// auto-removed (design §11.2.3).
func TestNextMalformedLeaseFailsClosed(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, _ := newEnv(t)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), taskFixture(t, "task-01", "2026-12-15T08:00:00Z"))
	leasePath := filepath.Join(d.cfg.StateDir, "probe-lease.json")
	for name, raw := range map[string]string{
		"truncated-json": `{"schema_version":"reprobe.probe-lease.v1","task_owner":"`,
		"wrong-schema":   `{"schema_version":"reprobe.probe-lease.v0","task_owner":"task-01","run_owner":"","claimed_at":"2026-12-15T08:00:00Z"}`,
	} {
		writeFile(t, leasePath, []byte(raw))
		dec, err := d.Next(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if dec.Action != ActionBusy || dec.ReasonCode != reasonLeaseIntegrity {
			t.Fatalf("%s lease = %+v, want busy with %s", name, dec, reasonLeaseIntegrity)
		}
		if _, err := os.Stat(leasePath); err != nil {
			t.Fatalf("%s lease was auto-removed: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(tasksRoot, "inbox", "task-01.json")); err != nil {
			t.Fatalf("inbox task claimed despite %s lease: %v", name, err)
		}
	}
}

// TestReconcileLeaseStrictParsing pins the strict lease decode contract: the
// lease parser must reject duplicate keys and trailing data the same way the
// artifact store rejects them (artifacts.DecodeStrict), classifying the lease
// invalid instead of trusting either payload.
func TestReconcileLeaseStrictParsing(t *testing.T) {
	t.Parallel()
	d, _, _, _ := newEnv(t)
	leasePath := filepath.Join(d.cfg.StateDir, "probe-lease.json")
	for name, raw := range map[string]string{
		"duplicate-run-owner": `{"schema_version":"reprobe.probe-lease.v1","task_owner":"task-01","run_owner":"run-a","run_owner":"run-b","claimed_at":"2026-12-15T08:00:00Z"}`,
		"trailing-garbage":    `{"schema_version":"reprobe.probe-lease.v1","task_owner":"task-01","run_owner":"","claimed_at":"2026-12-15T08:00:00Z"} trailing`,
	} {
		writeFile(t, leasePath, []byte(raw))
		rec, err := d.ReconcileLease(t.Context())
		if err != nil {
			t.Fatalf("%s: ReconcileLease error = %v, want LeaseInvalid classification", name, err)
		}
		if !rec.LeaseExists || !rec.LeaseInvalid || rec.Reclaimed {
			t.Fatalf("%s: ReconcileLease = %+v, want LeaseExists && LeaseInvalid", name, rec)
		}
		if _, err := os.Stat(leasePath); err != nil {
			t.Fatalf("%s: invalid lease was auto-removed: %v", name, err)
		}
	}
}

// TestNextRunOwnerWithoutMarkerFailsClosed covers the fail-closed branch
// where the lease names a run owner but the run never reached
// probe-complete: busy, no reclaim, no audit event (design §11.2.3).
func TestNextRunOwnerWithoutMarkerFailsClosed(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, store := newEnv(t)
	task := taskFixture(t, "task-01", "2026-12-15T08:00:00Z")
	taskID, hash := keyFor(t, task)
	run, action, err := store.Begin(taskID, hash, testVersion)
	if err != nil || action != artifacts.ActionProbe {
		t.Fatalf("Begin = (%v, %v), want ActionProbe", action, err)
	}
	if err := run.WriteCore(task, evidenceFor(t, run.ID()), resultFor(t, run.ID(), hash)); err != nil {
		t.Fatal(err)
	}
	// No MarkProbeComplete: the run has a sealed core but no marker, so
	// nothing proves the probe ended and reclaim must fail closed.
	leasePath := filepath.Join(d.cfg.StateDir, "probe-lease.json")
	writeFile(t, leasePath, []byte(`{"schema_version":"reprobe.probe-lease.v1","task_owner":"task-01","run_owner":"`+run.ID()+`","claimed_at":"2026-12-15T08:00:00Z"}`))
	writeFile(t, filepath.Join(tasksRoot, "inbox", "task-01.json"), task)

	dec, err := d.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != ActionBusy {
		t.Fatalf("markerless run lease = %+v, want busy", dec)
	}
	if _, err := os.Stat(leasePath); err != nil {
		t.Fatalf("markerless lease was auto-removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tasksRoot, "inbox", "task-01.json")); err != nil {
		t.Fatalf("inbox task claimed despite markerless run: %v", err)
	}
	events, err := os.ReadFile(filepath.Join(d.cfg.StateDir, "lease-events.ndjson"))
	if err == nil && strings.Contains(string(events), "stale_after_probe") {
		t.Fatalf("markerless run emitted stale_after_probe: %s", events)
	}
}

// TestConcurrentDispatchSingleClaim proves the filesystem lease grants at
// most one probe across racing dispatchers.
func TestConcurrentDispatchSingleClaim(t *testing.T) {
	t.Parallel()
	d, tasksRoot, _, _ := newEnv(t)
	writeFile(t, filepath.Join(tasksRoot, "inbox", "t1.json"), taskFixture(t, "task-01", "2026-12-15T08:00:01Z"))
	writeFile(t, filepath.Join(tasksRoot, "inbox", "t2.json"), taskFixture(t, "task-02", "2026-12-15T08:00:02Z"))
	const workers = 4
	decisions := make(chan Decision, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dec, err := d.Next(t.Context())
			if err != nil {
				t.Errorf("Next: %v", err)
				return
			}
			decisions <- dec
		}()
	}
	wg.Wait()
	close(decisions)
	claims := 0
	for dec := range decisions {
		switch dec.Action {
		case ActionRunAgent:
			claims++
		case ActionBusy, ActionNoop:
		default:
			t.Errorf("unexpected concurrent decision: %+v", dec)
		}
	}
	if claims != 1 {
		t.Fatalf("concurrent claims = %d, want exactly 1", claims)
	}
}
