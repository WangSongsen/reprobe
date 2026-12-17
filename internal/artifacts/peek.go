package artifacts

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// PeekState is a read-only observation of a run resolved by its idempotency
// key. The dispatcher uses it to route claimed tasks without ever creating
// or modifying a run.
type PeekState int

const (
	// PeekNone: no run exists for the key yet.
	PeekNone PeekState = iota
	// PeekPending: a run exists but never reached probe-complete. A retry
	// must create a new run (NFR-007); nothing is reusable.
	PeekPending
	// PeekProbeComplete: the probe finished and the marker verifies.
	// Advisory/report/finalize may resume; re-authentication is forbidden.
	PeekProbeComplete
	// PeekCompleted: completion verifies; the result is reusable.
	PeekCompleted
)

// Peek reports the run state for an idempotency key without side effects.
// A missing index reports PeekNone with an empty run id; a tampered run
// reports ErrTampered so callers fail closed.
func (s *Store) Peek(taskID, normalizedTaskHash, knowledgeVersion string) (PeekState, string, error) {
	if !validKey(taskID, normalizedTaskHash, knowledgeVersion) {
		return 0, "", fmt.Errorf("%w: malformed idempotency key", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	index, err := s.readIndex(s.indexPathFor(taskID, normalizedTaskHash, knowledgeVersion))
	if errors.Is(err, os.ErrNotExist) {
		return PeekNone, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	runID := index.CurrentRunID
	if !s.runDirExists(runID) {
		// The creator crashed between the index write and run dir creation;
		// Begin repairs that window. From the dispatcher's point of view the
		// probe never started.
		return PeekPending, "", nil
	}
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return 0, "", err
	}
	if tampered {
		return 0, "", fmt.Errorf("%w: run %s", ErrTampered, runID)
	}
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return 0, "", err
	}
	if incomplete {
		return PeekPending, "", nil
	}
	switch err := s.verify(runID); {
	case err == nil:
		complete, err := s.markerExists(runID, completionName)
		if err != nil {
			return 0, "", err
		}
		if complete {
			return PeekCompleted, runID, nil
		}
		return PeekProbeComplete, runID, nil
	case errors.Is(err, ErrIncomplete):
		return PeekPending, runID, nil
	case errors.Is(err, ErrTampered):
		return 0, "", fmt.Errorf("%w: run %s", ErrTampered, runID)
	default:
		return 0, "", err
	}
}

// HasAdvisory reports whether a validated advisory is staged for the run.
// Missing staging is not an error: the model may still produce it.
func (s *Store) HasAdvisory(runID string) (bool, error) {
	if !domain.ValidIdentifier(runID) {
		return false, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := os.Stat(filepath.Join(s.runDir(runID), stagingDirName, advisoryName))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// maxAdvisoryBytes bounds the staged advisory payload.
const maxAdvisoryBytes = 64 << 10

// StageAdvisory atomically writes the LLM advisory into advisory-staging/.
// It is only legal between probe-complete and completion; the payload must
// be valid JSON within the size bound. Schema validation stays with the
// application layer.
func (r *Run) StageAdvisory(raw []byte) error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(raw) > maxAdvisoryBytes || !json.Valid(raw) {
		return fmt.Errorf("%w: advisory payload", ErrInvalidInput)
	}
	incomplete, err := s.markerExists(r.runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
		return fmt.Errorf("%w: run %s marked incomplete", ErrIncomplete, r.runID)
	}
	tampered, err := s.markerExists(r.runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
		return fmt.Errorf("%w: run %s", ErrTampered, r.runID)
	}
	complete, err := s.markerExists(r.runID, completionName)
	if err != nil {
		return err
	}
	if complete {
		return fmt.Errorf("%w: run %s already completed", ErrProbeComplete, r.runID)
	}
	if err := s.verify(r.runID); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(r.runID), stagingDirName, advisoryName), raw)
}
