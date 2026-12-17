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
