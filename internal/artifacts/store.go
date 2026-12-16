package artifacts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
		// The index exists: everything below is a read-modify-write cycle
		// that the exclusive creation cannot linearize across processes.
		// Serialize on the per-key index lock and re-read the index so a
		// replacement never drops runs created by another process.
		unlock, lockErr := s.lockIndex(indexPath)
		if lockErr != nil {
			return nil, 0, lockErr
		}
		index, err = s.readIndex(indexPath)
		if errors.Is(err, os.ErrNotExist) {
			unlock()
			continue
		}
		if err != nil {
			unlock()
			return nil, 0, err
		}
		run, action, err := s.beginExisting(indexPath, index, taskID, normalizedTaskHash, knowledgeVersion)
		unlock()
		return run, action, err
	}
	// Every create round lost the exclusive-creation race to another
	// process. Reuse the contention sentinel so callers can recognize the
	// situation with errors.Is even after the retry budget is spent.
	return nil, 0, fmt.Errorf("%w: unresolved after three rounds", errIndexContended)
}

// beginExisting resolves Begin against a fresh index snapshot. Callers must
// hold the per-key index lock (lockIndex): the read-modify-write cycle here
// races across processes without it.
func (s *Store) beginExisting(indexPath string, index idempotencyIndex,
	taskID, normalizedTaskHash, knowledgeVersion string) (*Run, Action, error) {
	runID := index.CurrentRunID
	if !s.runDirExists(runID) {
		// The creator crashed between the index write and run dir
		// creation: materialize the recorded dir and fall through.
		if err := s.mkRunDir(runID); err != nil {
			return nil, 0, err
		}
	}
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return nil, 0, err
	}
	if tampered {
		return nil, 0, fmt.Errorf("%w: run %s", ErrTampered, runID)
	}
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return nil, 0, err
	}
	if incomplete {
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
		complete, err := s.markerExists(runID, completionName)
		if err != nil {
			return nil, 0, err
		}
		if complete {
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
		// Unlike Begin's createRun, this branch does not retry on EEXIST
		// from the exclusive creation: under the single-dispatcher
		// architecture ForceNewRun is only reached after Begin resolved
		// the key, so a second writer for the same key cannot be racing
		// here. If a future multi-writer design ever allows one, the
		// losing writer's EEXIST surfaces directly to the caller — which
		// fails closed instead of silently proceeding on stale state.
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
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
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
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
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
	probeComplete, err := s.markerExists(runID, probeCompleteName)
	if err != nil {
		return err
	}
	if probeComplete {
		raw, err := os.ReadFile(filepath.Join(dir, probeCompleteName))
		if err != nil {
			return err
		}
		var marker probeCompleteMarker
		if decodeStrict(raw, &marker) != nil || !marker.valid(runID, manifestHash, s.key) {
			return verifyErr(ErrTampered, tamperMarkerSchema)
		}
	} else {
		complete, err := s.markerExists(runID, completionName)
		if err != nil {
			return err
		}
		if complete {
			return verifyErr(ErrTampered, tamperMarkerMissing)
		}
		return verifyErr(ErrIncomplete, "")
	}
	complete, err := s.markerExists(runID, completionName)
	if err != nil {
		return err
	}
	if complete {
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
		probeComplete, merr := s.markerExists(runID, probeCompleteName)
		if merr != nil {
			return coreManifest{}, nil, merr
		}
		if probeComplete {
			return coreManifest{}, nil, verifyErr(ErrTampered, tamperCoreManifestMissing)
		}
		complete, merr := s.markerExists(runID, completionName)
		if merr != nil {
			return coreManifest{}, nil, merr
		}
		if complete {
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
	if errors.Is(err, os.ErrNotExist) {
		// The run dir and manifest exist but core/ is gone: a directory-level
		// deletion, the same tamper class as a byte flip (NFR-010).
		return verifyErr(ErrTampered, tamperCoreDirMissing)
	}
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

// writeIndexExclusive publishes the first index for a key. The linearization
// point is the atomic hard link of a fully written temp file onto the final
// path: the link fails with EEXIST when another process won the race, and a
// concurrent reader can never observe a partially written index (writing in
// place after O_EXCL would expose the empty file between create and write).
func (s *Store) writeIndexExclusive(indexPath string, index idempotencyIndex) error {
	raw, err := marshalStrict(index)
	if err != nil {
		return err
	}
	dir := filepath.Dir(indexPath)
	tmp, err := writeTemp(dir, raw)
	if err != nil {
		return err
	}
	if err := os.Link(tmp, indexPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(tmp)
	return syncDir(dir)
}

// lockIndex serializes read-modify-write cycles on one idempotency index
// across processes. The lock file lives next to the index and is never
// renamed or removed: flock binds to the open file description, so every
// participant must open the same stable path to contend on the same lock.
// The kernel drops the lock on process exit, so a crashed holder cannot
// wedge the key.
//
// Portability: syscall.Flock is Unix-only; like the hard-link publish and
// directory fsync this package already relies on Unix semantics throughout.
// syscall is deprecated, so a future cleanup should switch to
// golang.org/x/sys/unix.Flock with identical behavior. flock(2) can also
// fail with EINTR when interrupted by a signal: Go surfaces that error
// rather than retrying, and the current code propagates it (fail-closed);
// a bounded retry loop may be worth adding if that ever shows up in the
// field.
func (s *Store) lockIndex(indexPath string) (unlock func(), err error) {
	f, err := os.OpenFile(indexPath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open index lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock index: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// writeIndex atomically replaces an existing index. Atomicity only guards
// against torn reads: it does not linearize concurrent read-modify-write
// cycles across processes — two writers can silently drop each other's Runs.
// Begin serializes replacement cycles with the per-key index lock (see
// lockIndex); ForceNewRun instead relies on the single-dispatcher
// architecture (one writer per key at a time). Future additional writers
// must take the same lock or merge Runs before writing.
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
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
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

// writeTamperedMarker records the first tamper reason for a run. The sticky
// guard (check then write) is atomic only under the in-process store mutex:
// across processes it relies, like writeIndex, on the single-dispatcher
// architecture — one writer per run at a time, so two detectors never race.
// Even if a future multi-writer design allowed one, the atomic rename could
// only replace the marker with another valid reason, never corrupt it; the
// "first reason wins" audit trail would still be worth re-serializing on the
// per-key index lock before relying on it.
func (s *Store) writeTamperedMarker(runID, reason string) error {
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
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
