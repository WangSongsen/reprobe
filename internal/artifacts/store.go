package artifacts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Begin resolves the idempotency key to a run (design §11.3). The key is
// task_id + normalized_task_hash + knowledge_version. It never silently
// overwrites an existing run: new runs always get fresh ids, and crashed
// runs are marked incomplete rather than continued.
//
// The returned action reports what remains to do; ErrTampered means the key
// is blocked and only ForceNewRun may proceed.
func (s *Store) Begin(taskID, normalizedTaskHash, knowledgeVersion string) (*Run, Action, error) {
	if !validKey(taskID, normalizedTaskHash, knowledgeVersion) {
		return nil, 0, fmt.Errorf("%w: malformed idempotency key", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	indexPath := s.indexPathFor(taskID, normalizedTaskHash, knowledgeVersion)
	for range 3 {
		index, err := s.readIndex(indexPath)
		if errors.Is(err, os.ErrNotExist) {
			run, createErr := s.createRun(indexPath, taskID, normalizedTaskHash, knowledgeVersion)
			if errors.Is(createErr, errIndexContended) {
				continue
			}
			if createErr != nil {
				return nil, 0, createErr
			}
			return run, ActionProbe, nil
		}
		if err != nil {
			return nil, 0, err
		}
		runID := index.CurrentRunID
		if !s.runDirExists(runID) {
			// The creator crashed between the index write and run dir
			// creation: materialize the recorded dir and fall through.
			if err := s.mkRunDir(runID); err != nil {
				return nil, 0, err
			}
		}
		if s.markerExists(runID, tamperedName) {
			return nil, 0, fmt.Errorf("%w: run %s", ErrTampered, runID)
		}
		if s.markerExists(runID, incompleteName) {
			return s.startReplacementRun(indexPath, index, taskID, normalizedTaskHash, knowledgeVersion)
		}
		switch err := s.verify(runID); {
		case err == nil:
			// Cross-check that the run really belongs to this key.
			manifest, _, merr := s.readManifest(runID)
			if merr != nil || manifest.TaskID != index.TaskID ||
				manifest.NormalizedTaskHash != index.NormalizedTaskHash ||
				manifest.KnowledgeVersion != index.KnowledgeVersion {
				_ = s.writeTamperedMarker(runID, tamperManifestMismatch)
				return nil, 0, fmt.Errorf("%w: run %s does not match idempotency index", ErrTampered, runID)
			}
			action := ActionResume
			if s.markerExists(runID, completionName) {
				action = ActionReuse
			}
			return &Run{store: s, runID: runID, taskID: taskID,
				normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, action, nil
		case errors.Is(err, ErrIncomplete):
			return s.startReplacementRun(indexPath, index, taskID, normalizedTaskHash, knowledgeVersion)
		case errors.Is(err, ErrTampered):
			_ = s.writeTamperedMarker(runID, reasonOf(err))
			return nil, 0, fmt.Errorf("%w: run %s", ErrTampered, runID)
		default:
			return nil, 0, err
		}
	}
	return nil, 0, errors.New("artifacts: idempotency index contention")
}

var errIndexContended = errors.New("idempotency index already exists")

// createRun linearizes on the create-exclusive index file, then materializes
// the run directory. A crash between the two steps is repaired by Begin.
func (s *Store) createRun(indexPath, taskID, normalizedTaskHash, knowledgeVersion string) (*Run, error) {
	runID, err := newRunID()
	if err != nil {
		return nil, err
	}
	index := idempotencyIndex{
		SchemaVersion:      "reprobe.idempotency.v1",
		TaskID:             taskID,
		NormalizedTaskHash: normalizedTaskHash,
		KnowledgeVersion:   knowledgeVersion,
		Runs:               []string{runID},
		CurrentRunID:       runID,
	}
	if err := s.writeIndexExclusive(indexPath, index); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errIndexContended
		}
		return nil, err
	}
	if err := s.mkRunDir(runID); err != nil {
		_ = os.Remove(indexPath)
		return nil, err
	}
	return &Run{store: s, runID: runID, taskID: taskID,
		normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, nil
}

// startReplacementRun marks the crashed current run incomplete and switches
// the index to a fresh run. The old run directory is preserved.
func (s *Store) startReplacementRun(indexPath string, index idempotencyIndex,
	taskID, normalizedTaskHash, knowledgeVersion string) (*Run, Action, error) {
	if err := s.writeIncompleteMarker(index.CurrentRunID); err != nil {
		return nil, 0, err
	}
	runID, err := newRunID()
	if err != nil {
		return nil, 0, err
	}
	index.Runs = append(index.Runs, runID)
	index.CurrentRunID = runID
	if err := s.writeIndex(indexPath, index); err != nil {
		return nil, 0, err
	}
	if err := s.mkRunDir(runID); err != nil {
		return nil, 0, err
	}
	return &Run{store: s, runID: runID, taskID: taskID,
		normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, ActionProbe, nil
}

// ForceNewRun creates a fresh run even when the key is blocked by a tampered
// or completed run (design §11.3). The old run is never modified; the new run
// records an audit entry with the reason and the superseded run id.
// Authorization, frequency and budget enforcement stay with the caller.
func (s *Store) ForceNewRun(taskID, normalizedTaskHash, knowledgeVersion, reason string) (*Run, error) {
	if !validKey(taskID, normalizedTaskHash, knowledgeVersion) {
		return nil, fmt.Errorf("%w: malformed idempotency key", ErrInvalidInput)
	}
	if !validReason(reason) {
		return nil, fmt.Errorf("%w: force requires a non-empty audit reason (max 256 bytes, no control characters)", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	indexPath := s.indexPathFor(taskID, normalizedTaskHash, knowledgeVersion)
	index, err := s.readIndex(indexPath)
	superseded := ""
	runID, idErr := newRunID()
	if idErr != nil {
		return nil, idErr
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		index = idempotencyIndex{
			SchemaVersion:      "reprobe.idempotency.v1",
			TaskID:             taskID,
			NormalizedTaskHash: normalizedTaskHash,
			KnowledgeVersion:   knowledgeVersion,
			Runs:               []string{runID},
			CurrentRunID:       runID,
		}
		if err := s.writeIndexExclusive(indexPath, index); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		superseded = index.CurrentRunID
		index.Runs = append(index.Runs, runID)
		index.CurrentRunID = runID
		if err := s.writeIndex(indexPath, index); err != nil {
			return nil, err
		}
	}
	if err := s.mkRunDir(runID); err != nil {
		return nil, err
	}
	record := forceRecord{
		SchemaVersion:   "reprobe.force.v1",
		RunID:           runID,
		SupersededRunID: superseded,
		Reason:          reason,
		ForcedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := marshalStrict(record)
	if err != nil {
		return nil, err
	}
	if err := atomicWrite(filepath.Join(s.runDir(runID), forceName), raw); err != nil {
		return nil, err
	}
	return &Run{store: s, runID: runID, taskID: taskID,
		normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, nil
}

// Verify recomputes the core manifest and marker integrity from disk. On any
// violation it atomically marks the run tampered and fails closed; a tampered
// marker is sticky and cannot be cleared by automatic paths.
func (s *Store) Verify(runID string) error {
	if !identifierRe.MatchString(runID) {
		return fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.markerExists(runID, tamperedName) {
		return fmt.Errorf("%w: run %s", ErrTampered, runID)
	}
	if err := s.verify(runID); err != nil {
		if errors.Is(err, ErrTampered) {
			_ = s.writeTamperedMarker(runID, reasonOf(err))
		}
		return err
	}
	return nil
}

// verify recomputes integrity without side effects. A nil return means the
// probe-complete marker (and completion, if present) is valid.
func (s *Store) verify(runID string) error {
	if s.markerExists(runID, incompleteName) {
		return verifyErr(ErrIncomplete, "")
	}
	dir := s.runDir(runID)
	manifest, manifestRaw, err := s.readManifest(runID)
	if err != nil {
		return err
	}
	if err := s.checkCoreFiles(runID, manifest); err != nil {
		return err
	}
	if err := s.checkDirEntries(dir); err != nil {
		return err
	}
	manifestHash := sha256hex(manifestRaw)
	if s.markerExists(runID, probeCompleteName) {
		raw, err := os.ReadFile(filepath.Join(dir, probeCompleteName))
		if err != nil {
			return err
		}
		var marker probeCompleteMarker
		if decodeStrict(raw, &marker) != nil || !marker.valid(runID, manifestHash, s.key) {
			return verifyErr(ErrTampered, tamperMarkerSchema)
		}
	} else if s.markerExists(runID, completionName) {
		return verifyErr(ErrTampered, tamperMarkerMissing)
	} else {
		return verifyErr(ErrIncomplete, "")
	}
	if s.markerExists(runID, completionName) {
		raw, err := os.ReadFile(filepath.Join(dir, completionName))
		if err != nil {
			return err
		}
		var done completionMarker
		if decodeStrict(raw, &done) != nil || !done.valid(runID, manifestHash, dir) {
			return verifyErr(ErrTampered, tamperCompletionMismatch)
		}
	}
	return nil
}

func (s *Store) readManifest(runID string) (coreManifest, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.runDir(runID), manifestName))
	if errors.Is(err, os.ErrNotExist) {
		// A torn core is incomplete; a torn core under existing markers is not.
		if s.markerExists(runID, probeCompleteName) || s.markerExists(runID, completionName) {
			return coreManifest{}, nil, verifyErr(ErrTampered, tamperMarkerMissing)
		}
		return coreManifest{}, nil, verifyErr(ErrIncomplete, "")
	}
	if err != nil {
		return coreManifest{}, nil, err
	}
	var manifest coreManifest
	if decodeStrict(raw, &manifest) != nil || !manifest.valid(runID) {
		return coreManifest{}, nil, verifyErr(ErrTampered, tamperManifestSchema)
	}
	return manifest, raw, nil
}

func (s *Store) checkCoreFiles(runID string, manifest coreManifest) error {
	coreDir := filepath.Join(s.runDir(runID), coreDirName)
	entries, err := os.ReadDir(coreDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, tmpPrefix) {
			continue // Torn write from a crash before rename: ignored.
		}
		if entry.IsDir() || name != "task.json" && name != "evidence.json" && name != "result.json" {
			return verifyErr(ErrTampered, tamperUnknownFile)
		}
	}
	for name, want := range manifest.Files {
		raw, err := os.ReadFile(filepath.Join(coreDir, strings.TrimPrefix(name, "core/")))
		if err != nil || sha256hex(raw) != want {
			return verifyErr(ErrTampered, tamperManifestMismatch)
		}
	}
	return nil
}

// manifestHashOnDisk recomputes the hash of the on-disk core manifest.
func (s *Store) manifestHashOnDisk(runID string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(s.runDir(runID), manifestName))
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: run %s has no core manifest", ErrIncomplete, runID)
	}
	if err != nil {
		return "", err
	}
	return sha256hex(raw), nil
}

func (s *Store) mkRunDir(runID string) error {
	dir := s.runDir(runID)
	if err := os.MkdirAll(filepath.Join(dir, coreDirName), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, stagingDirName), 0o700); err != nil {
		return err
	}
	// Persist child entries before the parent entry itself.
	if err := syncDir(dir); err != nil {
		return err
	}
	return syncDir(filepath.Join(s.root, "runs"))
}

func (s *Store) writeIndexExclusive(indexPath string, index idempotencyIndex) error {
	raw, err := marshalStrict(index)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(indexPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(indexPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(indexPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(indexPath)
		return err
	}
	return syncDir(filepath.Dir(indexPath))
}

func (s *Store) writeIndex(indexPath string, index idempotencyIndex) error {
	raw, err := marshalStrict(index)
	if err != nil {
		return err
	}
	return atomicWrite(indexPath, raw)
}

func (s *Store) readIndex(indexPath string) (idempotencyIndex, error) {
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		return idempotencyIndex{}, err
	}
	var index idempotencyIndex
	if decodeStrict(raw, &index) != nil || !index.valid() {
		return idempotencyIndex{}, fmt.Errorf("%w: malformed idempotency index %s", ErrTampered, indexPath)
	}
	return index, nil
}

func (s *Store) writeIncompleteMarker(runID string) error {
	if s.markerExists(runID, incompleteName) {
		return nil
	}
	marker := incompleteMarker{
		SchemaVersion: "reprobe.incomplete.v1",
		RunID:         runID,
		MarkedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := marshalStrict(marker)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(runID), incompleteName), raw)
}

func (s *Store) writeTamperedMarker(runID, reason string) error {
	if s.markerExists(runID, tamperedName) {
		return nil // Sticky: the first reason is the audit trail.
	}
	marker := tamperedMarker{
		SchemaVersion: "reprobe.tampered.v1",
		RunID:         runID,
		DetectedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		Reason:        reason,
	}
	raw, err := marshalStrict(marker)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(runID), tamperedName), raw)
}
