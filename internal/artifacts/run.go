package artifacts

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// FinalizeOptions carries the derived artifacts attached at finalize. All are
// optional: advisory may be missing without changing the deterministic result
// (design §5.3/§5.4).
type FinalizeOptions struct {
	Advisory   []byte // advisory-staging/advisory.json, validated upstream
	Report     []byte // report.md
	ReportJSON []byte // report.json, the machine readable twin of report.md
	Audit      []byte // audit-manifest.json
}

// WriteCore atomically writes the three core artifacts and the SHA-256
// manifest. The manifest is written last: a crash before it leaves a run that
// is incomplete, never one that looks complete. The artifacts must match the
// declared idempotency key and run id; a mismatch is rejected before anything
// is written.
func (r *Run) WriteCore(task, evidence, result []byte) error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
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
	probeComplete, err := s.markerExists(r.runID, probeCompleteName)
	if err != nil {
		return err
	}
	if probeComplete {
		return fmt.Errorf("%w: run %s", ErrProbeComplete, r.runID)
	}

	// The underlying parse error is preserved via %v inside a %w wrap so
	// callers keep errors.Is(ErrInvalidInput) while losing no diagnostic
	// detail about why the artifact was rejected.
	taskObj, err := domain.ParseRetestTask(task)
	if err != nil {
		return fmt.Errorf("%w: task artifact: %v", ErrInvalidInput, err)
	}
	bundle, err := domain.ParseEvidenceBundle(evidence, r.runID)
	if err != nil {
		return fmt.Errorf("%w: evidence artifact: %v", ErrInvalidInput, err)
	}
	resultObj, err := domain.ParseRetestResult(result)
	if err != nil {
		return fmt.Errorf("%w: result artifact: %v", ErrInvalidInput, err)
	}
	_, normalizedHash, err := domain.NormalizeTask(taskObj)
	if err != nil {
		return fmt.Errorf("%w: task artifact: %v", ErrInvalidInput, err)
	}
	if taskObj.TaskID != r.taskID || normalizedHash != r.normalizedTaskHash ||
		resultObj.KnowledgeVersion != r.knowledgeVersion || resultObj.RunID != r.runID {
		return fmt.Errorf("%w: artifacts do not match the run key", ErrInvalidInput)
	}
	if err := domain.ValidateResultBinding(resultObj, taskObj, bundle); err != nil {
		return fmt.Errorf("%w: cross-artifact binding", ErrInvalidInput)
	}

	dir := s.runDir(r.runID)
	coreDir := filepath.Join(dir, coreDirName)
	if err := atomicWrite(filepath.Join(coreDir, "task.json"), task); err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(coreDir, "evidence.json"), evidence); err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(coreDir, "result.json"), result); err != nil {
		return err
	}
	manifest := coreManifest{
		SchemaVersion:      "reprobe.core-manifest.v1",
		RunID:              r.runID,
		TaskID:             taskObj.TaskID,
		NormalizedTaskHash: normalizedHash,
		KnowledgeVersion:   resultObj.KnowledgeVersion,
		Files: map[string]string{
			"core/task.json":     sha256hex(task),
			"core/evidence.json": sha256hex(evidence),
			"core/result.json":   sha256hex(result),
		},
	}
	raw, err := marshalStrict(manifest)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, manifestName), raw)
}

// MarkProbeComplete verifies the on-disk manifest and atomically writes the
// probe-complete marker, sealed with an HMAC fingerprint over the run id and
// manifest hash. Once it exists, no path may rewrite core (two-level
// idempotency, design §11.3).
func (r *Run) MarkProbeComplete() error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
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
	probeComplete, err := s.markerExists(r.runID, probeCompleteName)
	if err != nil {
		return err
	}
	if probeComplete {
		// Idempotent: an existing marker must re-verify against the key.
		if err := s.verify(r.runID); err != nil {
			if errors.Is(err, ErrTampered) {
				_ = s.writeTamperedMarker(r.runID, reasonOf(err))
			}
			return err
		}
		return nil
	}
	manifestHash, err := s.manifestHashOnDisk(r.runID)
	if err != nil {
		return err
	}
	marker := probeCompleteMarker{
		SchemaVersion:      "reprobe.probe-complete.v1",
		RunID:              r.runID,
		CoreManifestSHA256: manifestHash,
	}
	marker.Fingerprint = fingerprintMarker(s.key, r.runID, manifestHash)
	raw, err := marshalStrict(marker)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(r.runID), probeCompleteName), raw)
}

// Finalize attaches the derived artifacts, recomputes the core hash and
// atomically writes completion.json. Any integrity mismatch fails closed and
// marks the run tampered; the deterministic core is never modified here
// (design §5.3).
func (r *Run) Finalize(opts FinalizeOptions) error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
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
		// Idempotent: a completed run is verified, never rewritten.
		if err := s.verify(r.runID); err != nil {
			if errors.Is(err, ErrTampered) {
				_ = s.writeTamperedMarker(r.runID, reasonOf(err))
			}
			return err
		}
		return nil
	}
	if err := s.verify(r.runID); err != nil {
		if errors.Is(err, ErrTampered) {
			_ = s.writeTamperedMarker(r.runID, reasonOf(err))
		}
		return err
	}
	dir := s.runDir(r.runID)
	if opts.Advisory != nil {
		if err := atomicWrite(filepath.Join(dir, stagingDirName, advisoryName), opts.Advisory); err != nil {
			return err
		}
	}
	if opts.Report != nil {
		if err := atomicWrite(filepath.Join(dir, reportName), opts.Report); err != nil {
			return err
		}
	}
	if opts.ReportJSON != nil {
		if err := atomicWrite(filepath.Join(dir, reportJSONName), opts.ReportJSON); err != nil {
			return err
		}
	}
	if opts.Audit != nil {
		if err := atomicWrite(filepath.Join(dir, auditName), opts.Audit); err != nil {
			return err
		}
	}
	manifestHash, err := s.manifestHashOnDisk(r.runID)
	if err != nil {
		return err
	}
	// Record the advisory from disk, not from the options: an advisory may
	// have been staged earlier and the marker must reflect what exists.
	advisoryPresent, err := s.markerExists(r.runID, filepath.Join(stagingDirName, advisoryName))
	if err != nil {
		return err
	}
	done := completionMarker{
		SchemaVersion:        "reprobe.completion.v1",
		RunID:                r.runID,
		CoreManifestSHA256:   manifestHash,
		FinalizedAt:          time.Now().UTC().Format(time.RFC3339Nano),
		AdvisoryPresent:      advisoryPresent,
		ReportPresent:        opts.Report != nil,
		AuditManifestPresent: opts.Audit != nil,
	}
	raw, err := marshalStrict(done)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, completionName), raw)
}
