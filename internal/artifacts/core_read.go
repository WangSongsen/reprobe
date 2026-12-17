package artifacts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Core returns the three canonical core artifacts. Reading is only allowed
// after the probe-complete marker verifies: pre-probe bytes must never leave
// the store (design §11.3).
func (s *Store) Core(runID string) (task, evidence, result []byte, err error) {
	if !identifierRe.MatchString(runID) {
		return nil, nil, nil, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verify(runID); err != nil {
		return nil, nil, nil, err
	}
	dir := s.runDir(runID)
	for name, dst := range map[string]*[]byte{
		"task.json":     &task,
		"evidence.json": &evidence,
		"result.json":   &result,
	} {
		raw, err := os.ReadFile(filepath.Join(dir, coreDirName, name))
		if err != nil {
			return nil, nil, nil, err
		}
		*dst = raw
	}
	return task, evidence, result, nil
}

// TaskID returns the task id recorded in the run's core manifest. The
// manifest only becomes trustworthy once the run verifies (Store.Verify
// recomputes the core and checks the marker HMAC), so callers must verify
// first and must treat a mismatch against their own expectation as an
// integrity violation — exactly how the dispatcher cross-checks the probe
// lease owner against the run.
func (s *Store) TaskID(runID string) (string, error) {
	if !identifierRe.MatchString(runID) {
		return "", fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	manifest, _, err := s.readManifest(runID)
	if err != nil {
		return "", err
	}
	return manifest.TaskID, nil
}

// Advisory returns the staged advisory bytes, or (nil, nil) when no advisory
// was staged. Any other stat error fails closed.
func (s *Store) Advisory(runID string) ([]byte, error) {
	if !identifierRe.MatchString(runID) {
		return nil, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.runDir(runID), stagingDirName, advisoryName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}
