package artifacts

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// On-disk artifact names (design §11.1).
const (
	coreDirName       = "core"
	stagingDirName    = "advisory-staging"
	manifestName      = "core-manifest.json"
	probeCompleteName = "probe-complete.json"
	completionName    = "completion.json"
	incompleteName    = "incomplete.json"
	tamperedName      = "tampered.json"
	forceName         = "force.json"
	advisoryName      = "advisory.json"
	reportName        = "report.md"
	reportJSONName    = "report.json"
	auditName         = "audit-manifest.json"
)

// Tamper reasons recorded in tampered.json. Keep them stable: they are part
// of the on-disk audit trail.
const (
	tamperManifestMismatch   = "core_manifest_mismatch"
	tamperManifestSchema     = "manifest_schema_invalid"
	tamperMarkerMissing      = "probe_complete_missing_with_completion"
	tamperMarkerSchema       = "marker_schema_or_fingerprint_invalid"
	tamperCompletionMismatch = "completion_mismatch"
	tamperUnknownFile        = "unknown_file_in_run_dir"
	tamperCoreDirMissing     = "core_dir_missing"
	tamperStagingDirMissing  = "advisory_staging_dir_missing"
	// The core manifest vanished under a probe-complete marker: the probe
	// reached the marker, so the torn manifest is tampering, not a crash.
	tamperCoreManifestMissing = "core_manifest_missing_with_probe_complete"
)

type coreManifest struct {
	SchemaVersion      string            `json:"schema_version"`
	RunID              string            `json:"run_id"`
	TaskID             string            `json:"task_id"`
	NormalizedTaskHash string            `json:"normalized_task_hash"`
	KnowledgeVersion   string            `json:"knowledge_version"`
	Files              map[string]string `json:"files"`
}

func (m coreManifest) valid(runID string) bool {
	if m.SchemaVersion != "reprobe.core-manifest.v1" || m.RunID != runID ||
		!identifierRe.MatchString(m.TaskID) || !hashRe.MatchString(m.NormalizedTaskHash) ||
		!identifierRe.MatchString(m.KnowledgeVersion) || len(m.Files) != 3 {
		return false
	}
	for _, name := range []string{"core/task.json", "core/evidence.json", "core/result.json"} {
		if !hashRe.MatchString(m.Files[name]) {
			return false
		}
	}
	return true
}

type probeCompleteMarker struct {
	SchemaVersion      string `json:"schema_version"`
	RunID              string `json:"run_id"`
	CoreManifestSHA256 string `json:"core_manifest_sha256"`
	Fingerprint        string `json:"fingerprint"`
}

func (m probeCompleteMarker) valid(runID, manifestHash string, key Key) bool {
	want := fingerprintMarker(key, runID, manifestHash)
	return m.SchemaVersion == "reprobe.probe-complete.v1" && m.RunID == runID &&
		m.CoreManifestSHA256 == manifestHash &&
		len(m.Fingerprint) == len(want) && subtle.ConstantTimeCompare([]byte(m.Fingerprint), []byte(want)) == 1
}

type completionMarker struct {
	SchemaVersion        string `json:"schema_version"`
	RunID                string `json:"run_id"`
	CoreManifestSHA256   string `json:"core_manifest_sha256"`
	FinalizedAt          string `json:"finalized_at"`
	AdvisoryPresent      bool   `json:"advisory_present"`
	ReportPresent        bool   `json:"report_present"`
	AuditManifestPresent bool   `json:"audit_manifest_present"`
}

func (m completionMarker) valid(runID, manifestHash, dir string) bool {
	return m.SchemaVersion == "reprobe.completion.v1" && m.RunID == runID &&
		m.CoreManifestSHA256 == manifestHash && canonicalTime(m.FinalizedAt) != "" &&
		fileExists(filepath.Join(dir, stagingDirName, advisoryName)) == m.AdvisoryPresent &&
		fileExists(filepath.Join(dir, reportName)) == m.ReportPresent &&
		fileExists(filepath.Join(dir, auditName)) == m.AuditManifestPresent
}

type incompleteMarker struct {
	SchemaVersion string `json:"schema_version"`
	RunID         string `json:"run_id"`
	MarkedAt      string `json:"marked_at"`
}

type tamperedMarker struct {
	SchemaVersion string `json:"schema_version"`
	RunID         string `json:"run_id"`
	DetectedAt    string `json:"detected_at"`
	Reason        string `json:"reason"`
}

type forceRecord struct {
	SchemaVersion   string `json:"schema_version"`
	RunID           string `json:"run_id"`
	SupersededRunID string `json:"superseded_run_id"`
	Reason          string `json:"reason"`
	ForcedAt        string `json:"forced_at"`
}

type idempotencyIndex struct {
	SchemaVersion      string   `json:"schema_version"`
	TaskID             string   `json:"task_id"`
	NormalizedTaskHash string   `json:"normalized_task_hash"`
	KnowledgeVersion   string   `json:"knowledge_version"`
	Runs               []string `json:"runs"`
	CurrentRunID       string   `json:"current_run_id"`
}

func (i idempotencyIndex) valid() bool {
	if i.SchemaVersion != "reprobe.idempotency.v1" || !identifierRe.MatchString(i.TaskID) ||
		!hashRe.MatchString(i.NormalizedTaskHash) || !identifierRe.MatchString(i.KnowledgeVersion) ||
		len(i.Runs) == 0 || !identifierRe.MatchString(i.CurrentRunID) {
		return false
	}
	seen := make(map[string]bool, len(i.Runs))
	current := false
	for _, id := range i.Runs {
		if !identifierRe.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
		current = current || id == i.CurrentRunID
	}
	return current
}

// fingerprintMarker authenticates the probe-complete marker with the runtime
// key. It binds the run id: a marker can never be copied between runs.
func fingerprintMarker(key Key, runID, manifestHash string) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("probe-complete:" + runID + ":" + manifestHash))
	return fmt.Sprintf("hmac-sha256:%x", mac.Sum(nil))
}

func sha256Sum(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sha256hex(raw []byte) string {
	return "sha256:" + sha256Sum(raw)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// allowedRunRoot is the exhaustive run directory whitelist (design §11.1).
// Anything else present is an integrity violation.
var allowedRunRoot = map[string]bool{
	coreDirName:       true,
	stagingDirName:    true,
	manifestName:      true,
	probeCompleteName: true,
	completionName:    true,
	incompleteName:    true,
	tamperedName:      true,
	forceName:         true,
	reportName:        true,
	reportJSONName:    true,
	auditName:         true,
}

// checkDirEntries enforces the run directory whitelist. Temp files from torn
// writes are ignored; directories in file positions and vice versa are not.
func (s *Store) checkDirEntries(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, tmpPrefix) {
			continue
		}
		wantDir := name == coreDirName || name == stagingDirName
		if !allowedRunRoot[name] || entry.IsDir() != wantDir {
			return verifyErr(ErrTampered, tamperUnknownFile)
		}
	}
	stagingEntries, err := os.ReadDir(filepath.Join(dir, stagingDirName))
	if errors.Is(err, os.ErrNotExist) {
		// The run dir exists but its staging subdir is gone: the run reached
		// probe-complete with a created staging dir, so a missing one is a
		// deletion, the same tamper class as a byte flip (NFR-010).
		return verifyErr(ErrTampered, tamperStagingDirMissing)
	}
	if err != nil {
		return err
	}
	for _, entry := range stagingEntries {
		if strings.HasPrefix(entry.Name(), tmpPrefix) {
			continue
		}
		if entry.IsDir() || entry.Name() != advisoryName {
			return verifyErr(ErrTampered, tamperUnknownFile)
		}
	}
	return nil
}

// integrityError carries the fail-closed kind plus a stable tamper reason so
// callers can persist an audit trail before returning.
type integrityError struct {
	kind   error
	reason string
}

func (e *integrityError) Error() string {
	if e.kind == ErrIncomplete {
		return "run incomplete: no valid probe-complete marker"
	}
	return "run integrity violation: " + e.reason
}

func (e *integrityError) Unwrap() error { return e.kind }

func verifyErr(kind error, reason string) error {
	return &integrityError{kind: kind, reason: reason}
}

func reasonOf(err error) string {
	var ie *integrityError
	if errors.As(err, &ie) && ie.reason != "" {
		return ie.reason
	}
	return "integrity_check_failed"
}
