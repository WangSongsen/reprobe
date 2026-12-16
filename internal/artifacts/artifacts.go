// Package artifacts implements the atomic run store behind design §11: atomic
// core writes, two-level idempotency markers and fail-closed integrity
// verification.
//
// Trust model: everything inside the artifacts tree is attacker-influenceable
// storage. The store only relies on the runtime HMAC key (injected by the
// caller and never persisted) to authenticate the probe-complete marker;
// everything else is verified by recomputing SHA-256 hashes from disk.
//
// Two-level idempotency (design §11.3): the same task_id +
// normalized_task_hash + knowledge_version maps to one run. Before the
// probe-complete marker a crashed run is never continued; retry creates a new
// run and marks the old one incomplete. After the marker, retries resume the
// same run for advisory/report/finalize only and must never re-authenticate
// the target. Only completion.json marks a reusable business result. Any
// integrity violation fails closed: the run is marked tampered, all automatic
// paths refuse it, and only ForceNewRun with an audit reason may proceed.
package artifacts

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Key is the 32-byte runtime HMAC key for marker fingerprints. The caller
// injects it; it is never written into the artifacts tree. A zero key is
// rejected at Open.
type Key [32]byte

// Action reports what the caller must do for a run resolved by Begin.
type Action int

const (
	// ActionProbe is a fresh run: probe the target, write core and mark
	// probe-complete (dispatcher action run_agent).
	ActionProbe Action = iota
	// ActionResume is a probe-complete run: only advisory/report/audit
	// attach and finalize may proceed; re-authentication is forbidden
	// (dispatcher actions resume_advisory / finalize_without_model).
	ActionResume
	// ActionReuse is a completed run: the deterministic result can be
	// reused directly (dispatcher action archive_done).
	ActionReuse
)

func (a Action) String() string {
	switch a {
	case ActionProbe:
		return "probe"
	case ActionResume:
		return "resume"
	case ActionReuse:
		return "reuse"
	default:
		return fmt.Sprintf("Action(%d)", int(a))
	}
}

var (
	// ErrTampered reports a fail-closed integrity violation. Only
	// ForceNewRun may proceed afterwards; no automatic path may clear it.
	ErrTampered = errors.New("run integrity violation: fail closed")
	// ErrIncomplete reports a run that never reached probe-complete. It is
	// never continued; retries create a new run.
	ErrIncomplete = errors.New("run incomplete")
	// ErrProbeComplete reports an attempt to rewrite core after the
	// probe-complete marker, i.e. a forbidden second authentication.
	ErrProbeComplete = errors.New("run already probe-complete: re-authentication forbidden")
	// ErrInvalidInput reports malformed keys, reasons or core artifacts.
	ErrInvalidInput = errors.New("invalid input")
)

var (
	identifierRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hashRe       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Store owns the artifacts tree. It is safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	root string
	key  Key
}

// Open prepares the artifacts tree under root (design §11.1: runs/ and
// idempotency/). The HMAC key is required and never persisted.
func Open(root string, key Key) (*Store, error) {
	if key == (Key{}) {
		return nil, fmt.Errorf("%w: zero runtime key", ErrInvalidInput)
	}
	if err := os.MkdirAll(filepath.Join(root, "runs"), 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, "idempotency"), 0o700); err != nil {
		return nil, err
	}
	return &Store{root: root, key: key}, nil
}

// Run is a handle on one run directory. The zero value is unusable.
type Run struct {
	store              *Store
	runID              string
	taskID             string
	normalizedTaskHash string
	knowledgeVersion   string
}

// ID returns the run id. Every artifact inside the run references it.
func (r *Run) ID() string { return r.runID }

func (s *Store) runDir(runID string) string {
	return filepath.Join(s.root, "runs", runID)
}

func (s *Store) indexPathFor(taskID, hash, version string) string {
	sum := sha256Sum([]byte(taskID + "\x00" + hash + "\x00" + version))
	return filepath.Join(s.root, "idempotency", sum+".json")
}

// markerExists reports whether the named marker file is present. Only
// os.IsNotExist is swallowed: any other stat error (permission, I/O, a run
// path that is not a directory) is returned so callers fail closed instead
// of silently treating an unreadable run as marker-free and proceeding to
// rewrite it.
func (s *Store) markerExists(runID, name string) (bool, error) {
	_, err := os.Stat(filepath.Join(s.runDir(runID), name))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

func (s *Store) runDirExists(runID string) bool {
	info, err := os.Stat(s.runDir(runID))
	return err == nil && info.IsDir()
}

func validKey(taskID, normalizedTaskHash, knowledgeVersion string) bool {
	return identifierRe.MatchString(taskID) && hashRe.MatchString(normalizedTaskHash) &&
		identifierRe.MatchString(knowledgeVersion)
}

func validReason(reason string) bool {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 256 {
		return false
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func newRunID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return "run-" + hex.EncodeToString(buf), nil
}

func canonicalTime(s string) string {
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	out := v.UTC().Format(time.RFC3339Nano)
	if out != s {
		return ""
	}
	return out
}
