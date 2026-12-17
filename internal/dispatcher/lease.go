package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/WangSongsen/reprobe/internal/artifacts"
)

// probeLease is the single active-probe record (design §11.1). It is created
// exclusively by the dispatcher before the inbox→processing claim and
// released only by the CLI after probe-complete or a pre-probe failure
// archive. A crash between those points leaves a stale lease that
// ReconcileLease classifies.
type probeLease struct {
	SchemaVersion string `json:"schema_version"`
	TaskOwner     string `json:"task_owner"`
	RunOwner      string `json:"run_owner"`
	ClaimedAt     string `json:"claimed_at"`
}

const (
	leaseSchemaVersion = "reprobe.probe-lease.v1"
	leaseName          = "probe-lease.json"
	leaseEventsName    = "lease-events.ndjson"
)

var (
	ownerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ReconcileResult describes the lease state before a scheduling round.
type ReconcileResult struct {
	LeaseExists   bool
	LeaseInvalid  bool // unreadable or schema-invalid: fail closed
	Ownerless     bool // run owner never filled: the claim-crash window
	OwnerMismatch bool // run owner belongs to a different task: fail closed
	Reclaimed     bool // stale-after-probe: removed with an audit event
	RunID         string
}

// acquireLease creates the lease exclusively. It fails with os.ErrExist when
// another process holds it; that race is the cross-process serialization of
// competing dispatchers.
func (d *Dispatcher) acquireLease(taskOwner string) error {
	if !ownerRe.MatchString(taskOwner) {
		return fmt.Errorf("lease: invalid task owner %q", taskOwner)
	}
	lease := probeLease{
		SchemaVersion: leaseSchemaVersion,
		TaskOwner:     taskOwner,
		ClaimedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	path := filepath.Join(d.cfg.StateDir, leaseName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// A failed write tears the partial lease down. The remove is safe only
	// because O_EXCL created the file in this call alone: no other dispatcher
	// can hold or have replaced it, so the cleanup can never destroy a
	// competing process's lease.
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// AttachRunOwner records the run id the CLI created after its probe began.
// It is the contract that makes stale-after-probe reclaim safe: a lease with
// a run owner whose probe-complete marker verifies can be reclaimed; without
// the owner nothing can be proven and the system fails closed.
//
// The check-then-write (RunOwner still empty) is a read-modify-write window:
// it is atomic only against other writes through this Dispatcher, not across
// processes. Like the artifacts package's writeIndex, it relies on the
// single-dispatcher architecture — the lease is held exclusively and only the
// holder's retest command attaches the run owner, so no second writer can
// interleave. Even if a future multi-writer design allowed one, the atomic
// rename could only replace the lease with another valid one, never corrupt
// it; the resulting owner mismatch would then be caught fail-closed by
// ReconcileLease instead of being silently reclaimed.
func (d *Dispatcher) AttachRunOwner(runID string) error {
	if !ownerRe.MatchString(runID) {
		return fmt.Errorf("lease: invalid run owner %q", runID)
	}
	lease, err := d.readLease()
	if err != nil {
		return err
	}
	if lease.RunOwner != "" {
		return fmt.Errorf("lease: run owner already attached")
	}
	lease.RunOwner = runID
	return d.writeLease(lease)
}

// ReleaseLease removes the lease after probe-complete or a pre-probe failure
// archive. Idempotent: a missing lease is not an error.
func (d *Dispatcher) ReleaseLease() error {
	err := os.Remove(filepath.Join(d.cfg.StateDir, leaseName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ReconcileLease classifies the lease for one scheduling round.
func (d *Dispatcher) ReconcileLease(_ context.Context) (ReconcileResult, error) {
	lease, err := d.readLease()
	if errors.Is(err, os.ErrNotExist) {
		return ReconcileResult{}, nil
	}
	if err != nil {
		// Unreadable or strict-decode rejected (unknown fields, duplicate
		// keys, trailing data): the lease cannot be trusted. It fails closed
		// as invalid and is never auto-removed (design §11.2.3).
		return ReconcileResult{LeaseExists: true, LeaseInvalid: true}, nil
	}
	res := ReconcileResult{LeaseExists: true}
	if lease.SchemaVersion != leaseSchemaVersion ||
		(lease.TaskOwner != "" && !ownerRe.MatchString(lease.TaskOwner)) ||
		(lease.RunOwner != "" && !ownerRe.MatchString(lease.RunOwner)) ||
		canonicalTime(lease.ClaimedAt) == "" {
		res.LeaseInvalid = true
		return res, nil
	}
	if lease.RunOwner == "" {
		res.Ownerless = true
		return res, nil
	}
	// A run owner exists: reclaim only when the probe-complete marker and
	// core manifest fully verify (design §11.2.2). Any other state — probe
	// in flight, torn write, tampering — stays busy and fails closed.
	if err := d.cfg.Store.Verify(lease.RunOwner); err != nil {
		return res, nil
	}
	// The verified run proves its own task id (the core manifest is covered
	// by the probe-complete marker HMAC). The lease's task owner must match
	// it: a mismatch means this lease does not describe that run, and
	// reclaiming it would license a probe the dispatcher never granted
	// (design §11.2.3: owner mismatch fails closed, busy).
	taskID, err := d.cfg.Store.TaskID(lease.RunOwner)
	if err != nil {
		return ReconcileResult{}, err
	}
	if taskID != lease.TaskOwner {
		res.OwnerMismatch = true
		return res, nil
	}
	if err := d.ReleaseLease(); err != nil {
		return ReconcileResult{}, err
	}
	if err := d.appendLeaseEvent("stale_after_probe", lease.RunOwner, lease.TaskOwner); err != nil {
		return ReconcileResult{}, err
	}
	res.Reclaimed = true
	res.RunID = lease.RunOwner
	return res, nil
}

func (d *Dispatcher) readLease() (probeLease, error) {
	raw, err := os.ReadFile(filepath.Join(d.cfg.StateDir, leaseName))
	if err != nil {
		return probeLease{}, err
	}
	var lease probeLease
	if err := artifacts.DecodeStrict(raw, &lease); err != nil {
		return probeLease{}, fmt.Errorf("lease: malformed: %w", err)
	}
	return lease, nil
}

func (d *Dispatcher) writeLease(lease probeLease) error {
	raw, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.cfg.StateDir, "lease-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(d.cfg.StateDir, leaseName))
}

// appendLeaseEvent appends a redacted audit line to the lease event log.
func (d *Dispatcher) appendLeaseEvent(event, runID, taskOwner string) error {
	line := struct {
		Event     string `json:"event"`
		RunID     string `json:"run_id,omitempty"`
		TaskOwner string `json:"task_owner,omitempty"`
		At        string `json:"at"`
	}{
		Event:     event,
		RunID:     runID,
		TaskOwner: taskOwner,
		At:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(d.cfg.StateDir, leaseEventsName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func canonicalTime(s string) string {
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	if v.UTC().Format(time.RFC3339Nano) != s {
		return ""
	}
	return s
}
