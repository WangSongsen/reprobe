// Package dispatcher implements design §11.2: the deterministic, model-free
// scheduler cell that picks work before any LLM is involved. It owns the task
// state directories (inbox/processing/done/failed), the single active-probe
// lease, and the mapping from task to run state.
//
// Trust model: the dispatcher never resolves credentials, never contacts the
// target network and never calls a model provider. Every decision it emits is
// derivable from files on disk; the JSON payload therefore never carries
// target addresses or credential references.
package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/domain"
)

// Action is the deterministic instruction a scheduler cell hands downstream.
type Action string

const (
	// ActionNoop means there is nothing to run and no model may be invoked.
	ActionNoop Action = "noop"
	// ActionRunAgent means a fresh probe is required: start the Agent.
	ActionRunAgent Action = "run_agent"
	// ActionResumeAdvisory means the probe is complete and the model must
	// produce or repair the advisory for the existing run.
	ActionResumeAdvisory Action = "resume_advisory"
	// ActionFinalizeWithoutModel means finalize may proceed without any
	// model call (a valid advisory is already staged).
	ActionFinalizeWithoutModel Action = "finalize_without_model"
	// ActionArchiveDone means a completed task was moved to done; no model
	// call is needed but the run is reusable.
	ActionArchiveDone Action = "archive_done"
	// ActionBusy means the single active-probe lease is held (or stuck in a
	// window that requires manual recovery) and nothing may be claimed.
	ActionBusy Action = "busy"
	// ActionFailed means an integrity or policy violation was observed and
	// no automatic path may proceed (fail closed).
	ActionFailed Action = "failed"
)

// Decision is the scheduler cell output. It intentionally contains no target
// data: only opaque task handles, run ids and machine-checkable codes.
type Decision struct {
	Action     Action `json:"action"`
	TaskHandle string `json:"task_handle,omitempty"`
	RunID      string `json:"run_id,omitempty"`
	ReasonCode string `json:"reason_code,omitempty"`
	ErrorClass string `json:"error_class,omitempty"`
}

// Reason codes for decisions that need one.
const (
	reasonNoWork             = "no_work"
	reasonProbeInFlight      = "probe_in_flight"
	reasonLeaseOwnerless     = "lease_ownerless"
	reasonLeaseOwnerMismatch = "lease_owner_mismatch"
	reasonLeaseIntegrity     = "lease_integrity"
	reasonRunTampered        = "run_tampered"
)

// Error classes surfaced to operators, never raw content.
const (
	errClassLeaseOwnerless = "lease_ownerless"
	errClassLeaseIntegrity = "lease_integrity"
	errClassRunTampered    = "run_tampered"
	errClassTaskInvalid    = "invalid_task"
)

// Config wires the dispatcher to the on-disk locations it manages.
type Config struct {
	TasksDir         string // contains inbox/, processing/, done/, failed/
	StateDir         string // contains probe-lease.json and lease-events.ndjson
	Store            *artifacts.Store
	KnowledgeVersion string
}

// Dispatcher is a deterministic scheduler cell. It is safe for concurrent
// use: the filesystem lease linearizes competing claims.
type Dispatcher struct {
	cfg Config
}

// New validates the config and prepares the state directories.
func New(cfg Config) (*Dispatcher, error) {
	if cfg.TasksDir == "" || cfg.StateDir == "" || cfg.Store == nil || cfg.KnowledgeVersion == "" {
		return nil, errors.New("dispatcher: missing config")
	}
	for _, d := range []string{"inbox", "processing", "done", "failed"} {
		if err := os.MkdirAll(filepath.Join(cfg.TasksDir, d), 0o755); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	return &Dispatcher{cfg: cfg}, nil
}

// Next produces exactly one decision for one scheduling round. The order is
// fixed by design §11.2: reconcile the lease, service already-claimed tasks,
// then claim the oldest inbox task.
func (d *Dispatcher) Next(ctx context.Context) (Decision, error) {
	rec, err := d.ReconcileLease(ctx)
	if err != nil {
		return Decision{Action: ActionBusy, ReasonCode: reasonLeaseIntegrity, ErrorClass: errClassLeaseIntegrity}, nil
	}
	if rec.LeaseExists && !rec.Reclaimed {
		code, class := reasonProbeInFlight, ""
		if rec.LeaseInvalid {
			code, class = reasonLeaseIntegrity, errClassLeaseIntegrity
		} else if rec.Ownerless {
			code, class = reasonLeaseOwnerless, errClassLeaseOwnerless
		} else if rec.OwnerMismatch {
			code, class = reasonLeaseOwnerMismatch, errClassLeaseIntegrity
		}
		return Decision{Action: ActionBusy, ReasonCode: code, ErrorClass: class}, nil
	}

	// Service claimed-but-unarchived tasks first: complete their lifecycle
	// before claiming new probes.
	processed, err := d.processingTasks()
	if err != nil {
		return Decision{}, err
	}
	archived := ""
	for _, t := range processed {
		taskID, _, runID, state, err := d.resolveRun(t)
		if err != nil {
			if errors.Is(err, artifacts.ErrTampered) {
				return Decision{Action: ActionFailed, TaskHandle: t.handle, ReasonCode: reasonRunTampered, ErrorClass: errClassRunTampered}, nil
			}
			return Decision{}, err
		}
		switch state {
		case artifacts.PeekCompleted:
			if err := moveTask(d.cfg.TasksDir, "processing", t.name, "done", t.name); err != nil {
				return Decision{}, err
			}
			archived = taskID
		case artifacts.PeekProbeComplete:
			present, err := d.cfg.Store.HasAdvisory(runID)
			if err != nil {
				return Decision{}, err
			}
			if present {
				return Decision{Action: ActionFinalizeWithoutModel, TaskHandle: taskID, RunID: runID}, nil
			}
			return Decision{Action: ActionResumeAdvisory, TaskHandle: taskID, RunID: runID}, nil
		default:
			// The task was claimed but the probe never completed: retry
			// semantics create a new run (NFR-007). The task is already in
			// processing, so only the lease needs to be taken.
			return d.claimTask(t, true), nil
		}
	}
	if archived != "" {
		return Decision{Action: ActionArchiveDone, TaskHandle: archived}, nil
	}

	// Nothing claimed needs service: pick the oldest inbox task.
	tasks, err := d.inboxTasks()
	if err != nil {
		return Decision{}, err
	}
	if len(tasks) == 0 {
		return Decision{Action: ActionNoop, ReasonCode: reasonNoWork}, nil
	}
	return d.claimInboxTask(tasks[0])
}

// claimInboxTask resolves the idempotency key before claiming an inbox task
// (design §11.2.4/§11.2.5): a re-enqueued task whose run already completed is
// archived for reuse without any model call, and a probe-complete run resumes
// its advisory instead of re-authenticating the target. Only a key with no
// reusable run state may start a fresh probe.
func (d *Dispatcher) claimInboxTask(t taskEntry) (Decision, error) {
	taskID, _, runID, state, err := d.resolveRunIn("inbox", t)
	if err != nil {
		if errors.Is(err, artifacts.ErrTampered) {
			return Decision{Action: ActionFailed, TaskHandle: t.handle, ReasonCode: reasonRunTampered, ErrorClass: errClassRunTampered}, nil
		}
		return Decision{}, err
	}
	switch state {
	case artifacts.PeekCompleted:
		// The completed run verifies: archive the re-enqueued task and reuse
		// the result. No lease, no model, no target contact. The inbox name
		// is arbitrary, so the archive canonicalizes it to {handle}.json —
		// the same invariant the claim path enforces for processing/.
		if err := moveTask(d.cfg.TasksDir, "inbox", t.name, "done", t.handle+".json"); err != nil {
			return Decision{}, err
		}
		return Decision{Action: ActionArchiveDone, TaskHandle: taskID}, nil
	case artifacts.PeekProbeComplete:
		// The probe finished but finalize never ran: claim the task under its
		// canonical name so the next round services it from processing, and
		// resume the advisory. No fresh lease is needed — no probe can start
		// from this decision (design §11.2.5).
		if err := moveTask(d.cfg.TasksDir, "inbox", t.name, "processing", t.handle+".json"); err != nil {
			return Decision{}, err
		}
		present, err := d.cfg.Store.HasAdvisory(runID)
		if err != nil {
			return Decision{}, err
		}
		if present {
			return Decision{Action: ActionFinalizeWithoutModel, TaskHandle: taskID, RunID: runID}, nil
		}
		return Decision{Action: ActionResumeAdvisory, TaskHandle: taskID, RunID: runID}, nil
	default:
		// No reusable run state: a fresh probe is genuinely required. The
		// claim path takes the lease and moves the file inbox → processing.
		return d.claimTask(t, false), nil
	}
}

// claimTask takes the lease and, for inbox tasks, moves the file
// inbox → processing under its canonical handle name (design §11.2.2).
func (d *Dispatcher) claimTask(t taskEntry, alreadyClaimed bool) Decision {
	if err := d.acquireLease(t.handle); err != nil {
		if errors.Is(err, os.ErrExist) {
			return Decision{Action: ActionBusy, ReasonCode: reasonProbeInFlight}
		}
		return Decision{Action: ActionFailed, ReasonCode: reasonLeaseIntegrity, ErrorClass: errClassLeaseIntegrity}
	}
	if !alreadyClaimed {
		if err := moveTask(d.cfg.TasksDir, "inbox", t.name, "processing", t.handle+".json"); err != nil {
			_ = d.ReleaseLease()
			return Decision{Action: ActionFailed, ReasonCode: reasonLeaseIntegrity, ErrorClass: errClassLeaseIntegrity}
		}
	}
	return Decision{Action: ActionRunAgent, TaskHandle: t.handle}
}

type taskEntry struct {
	name    string // file name inside the state directory
	handle  string // opaque task handle (the validated task id)
	created time.Time
	taskID  string
}

// inboxTasks scans and validates the inbox, quarantining bypass files.
func (d *Dispatcher) inboxTasks() ([]taskEntry, error) {
	return d.validatedTasks("inbox")
}

// processingTasks scans and validates the processing directory. A task that
// became invalid while claimed is quarantined: it must never reach a model.
func (d *Dispatcher) processingTasks() ([]taskEntry, error) {
	return d.validatedTasks("processing")
}

// validatedTasks scans one state directory, quarantining malformed task
// files, and returns the surviving entries in FIFO order.
func (d *Dispatcher) validatedTasks(state string) ([]taskEntry, error) {
	entries, err := d.scanDir(state)
	if err != nil {
		return nil, err
	}
	var tasks []taskEntry
	for _, e := range entries {
		parsed, err := d.validateTaskFile(state, e)
		if err != nil {
			if qerr := d.quarantine(state, e); qerr != nil {
				return nil, qerr
			}
			continue
		}
		tasks = append(tasks, parsed)
	}
	sortEntries(tasks)
	return tasks, nil
}

// scanDir lists regular *.json files, ignoring anything else (sidecars,
// editor droppings).
func (d *Dispatcher) scanDir(state string) ([]string, error) {
	dir := filepath.Join(d.cfg.TasksDir, state)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// validateTaskFile parses one task file strictly and derives its handle.
func (d *Dispatcher) validateTaskFile(state, name string) (taskEntry, error) {
	raw, err := os.ReadFile(filepath.Join(d.cfg.TasksDir, state, name))
	if err != nil {
		return taskEntry{}, err
	}
	task, err := domain.ParseRetestTask(raw)
	if err != nil {
		return taskEntry{}, fmt.Errorf("%w: %s", errInvalidTask, name)
	}
	created, err := time.Parse(time.RFC3339Nano, task.CreatedAt)
	if err != nil {
		return taskEntry{}, fmt.Errorf("%w: %s", errInvalidTask, name)
	}
	return taskEntry{name: name, handle: task.TaskID, created: created, taskID: task.TaskID}, nil
}

var errInvalidTask = errors.New("invalid task")

// resolveRun derives the idempotency key and the read-only run state for a
// claimed task.
func (d *Dispatcher) resolveRun(t taskEntry) (taskID, hash, runID string, state artifacts.PeekState, err error) {
	return d.resolveRunIn("processing", t)
}

// resolveRunIn derives the idempotency key and the read-only run state for a
// task in the given state directory. The inbox uses it too: the idempotency
// index must be consulted before a claim, never after (design §11.2.4).
func (d *Dispatcher) resolveRunIn(stateDir string, t taskEntry) (taskID, hash, runID string, state artifacts.PeekState, err error) {
	raw, err := os.ReadFile(filepath.Join(d.cfg.TasksDir, stateDir, t.name))
	if err != nil {
		return "", "", "", 0, err
	}
	task, err := domain.ParseRetestTask(raw)
	if err != nil {
		return "", "", "", 0, fmt.Errorf("%w: %s", errInvalidTask, t.name)
	}
	_, hash, err = domain.NormalizeTask(task)
	if err != nil {
		return "", "", "", 0, err
	}
	state, runID, err = d.cfg.Store.Peek(task.TaskID, hash, d.cfg.KnowledgeVersion)
	return task.TaskID, hash, runID, state, err
}

// quarantine moves a malformed task file into failed/ together with a
// redacted reason sidecar. The sidecar never echoes task content.
func (d *Dispatcher) quarantine(state, name string) error {
	reason := struct {
		SchemaVersion string `json:"schema_version"`
		ReasonClass   string `json:"reason_class"`
		QuarantinedAt string `json:"quarantined_at"`
	}{
		SchemaVersion: "reprobe.quarantine.v1",
		ReasonClass:   errClassTaskInvalid,
		QuarantinedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(reason)
	if err != nil {
		return err
	}
	if err := moveTask(d.cfg.TasksDir, state, name, "failed", name); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(d.cfg.TasksDir, "failed", name+".reason.json"), raw, 0o644); err != nil {
		return err
	}
	return nil
}

// moveTask renames a task file between state directories, optionally
// canonicalizing the file name to the task handle (design §11.2.2: the
// same-filesystem rename is the atomic claim).
func moveTask(tasksDir, from, fromName, to, toName string) error {
	return os.Rename(
		filepath.Join(tasksDir, from, fromName),
		filepath.Join(tasksDir, to, toName),
	)
}

func sortEntries(tasks []taskEntry) {
	sort.SliceStable(tasks, func(i, j int) bool {
		if tasks[i].created.Equal(tasks[j].created) {
			return tasks[i].taskID < tasks[j].taskID
		}
		return tasks[i].created.Before(tasks[j].created)
	})
}
