package artifacts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// flipByte corrupts one byte of the file at path and reports which byte index
// was changed so callers can restore it.
func flipByte(t *testing.T, path string, index int) byte {
	t.Helper()
	raw := mustRead(t, path)
	if index >= len(raw) {
		t.Fatalf("flip index %d beyond file size %d", index, len(raw))
	}
	original := raw[index]
	raw[index] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("flip write: %v", err)
	}
	return original
}

func restoreByte(t *testing.T, path string, index int, value byte) {
	t.Helper()
	raw := mustRead(t, path)
	raw[index] = value
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("restore write: %v", err)
	}
}

func assertTampered(t *testing.T, err error, context string) {
	t.Helper()
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("%s: err = %v, want ErrTampered", context, err)
	}
}

// NFR-010: any single-byte change to task/evidence/result makes finalize fail
// closed, marks the run tampered and never touches completion.
func TestTamperCoreByteFailClosed(t *testing.T) {
	store, root := openStore(t)
	run, runID := probeRun(t, store)
	resultPath := filepath.Join(root, "runs", runID, "core/result.json")
	flipByte(t, resultPath, 100)

	err := store.Verify(runID)
	assertTampered(t, err, "Verify after core tamper")
	if _, statErr := os.Stat(filepath.Join(root, "runs", runID, "tampered.json")); statErr != nil {
		t.Fatalf("tampered.json not written: %v", statErr)
	}

	// Finalize after tamper must fail closed and never create completion.json.
	err = run.Finalize(FinalizeOptions{Report: testReport})
	assertTampered(t, err, "Finalize after core tamper")
	if _, statErr := os.Stat(filepath.Join(root, "runs", runID, "completion.json")); statErr == nil {
		t.Fatal("Finalize after tamper must not create completion.json")
	}

	// The dispatcher path must refuse the idempotency key entirely.
	if _, _, err := store.Begin(testTaskID, testHash, testVersion); !errors.Is(err, ErrTampered) {
		t.Fatalf("Begin on tampered run: err = %v, want ErrTampered", err)
	}
}

func TestTamperManifestFailClosed(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	manifestPath := filepath.Join(root, "runs", runID, "core-manifest.json")
	// Corrupt one hex digit of a hash field inside a structurally valid manifest.
	raw := mustRead(t, manifestPath)
	corrupted := strings.Replace(string(raw), `"sha256:`, `"sha256:0`, 1)
	if corrupted == string(raw) {
		t.Fatal("manifest did not contain a sha256 value to corrupt")
	}
	if err := os.WriteFile(manifestPath, []byte(corrupted), 0o600); err != nil {
		t.Fatalf("write corrupted manifest: %v", err)
	}

	err := store.Verify(runID)
	assertTampered(t, err, "Verify after manifest tamper")
	if _, _, err := store.Begin(testTaskID, testHash, testVersion); !errors.Is(err, ErrTampered) {
		t.Fatalf("Begin on tampered run: err = %v, want ErrTampered", err)
	}
}

// A forged probe-complete marker with a wrong HMAC fingerprint must fail closed.
func TestTamperMarkerForgeryFailClosed(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	markerPath := filepath.Join(root, "runs", runID, "probe-complete.json")
	var marker probeCompleteMarker
	if err := decodeStrict(mustRead(t, markerPath), &marker); err != nil {
		t.Fatalf("parse marker: %v", err)
	}
	// Flip one hex digit of the fingerprint: schema still valid, key absent.
	marker.Fingerprint = "0" + marker.Fingerprint[1:]
	forged, err := marshalStrict(marker)
	if err != nil {
		t.Fatalf("marshal forged marker: %v", err)
	}
	if err := os.WriteFile(markerPath, forged, 0o600); err != nil {
		t.Fatalf("write forged marker: %v", err)
	}

	assertTampered(t, store.Verify(runID), "Verify after marker forgery")
}

// completion.json without a valid probe-complete marker is an ordering
// violation: the run can only have reached completion through the marker.
func TestCompletionWithoutProbeCompleteFailClosed(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	if err := os.Remove(filepath.Join(root, "runs", runID, "probe-complete.json")); err != nil {
		t.Fatalf("remove marker: %v", err)
	}
	assertTampered(t, store.Verify(runID), "Verify with completion but no marker")
}

func TestUnknownFileInCoreFailClosed(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	if err := os.WriteFile(filepath.Join(root, "runs", runID, "core", "evil.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("plant unknown core file: %v", err)
	}
	assertTampered(t, store.Verify(runID), "Verify with unknown core file")
}

// Tampered is sticky: even if the bytes are restored, no automatic path may
// clear the marker or reuse the run.
func TestTamperedStickyEvenAfterRestore(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	resultPath := filepath.Join(root, "runs", runID, "core/result.json")
	original := flipByte(t, resultPath, 100)

	assertTampered(t, store.Verify(runID), "first Verify")
	restoreByte(t, resultPath, 100, original)

	// Bytes are back to a verifiable state, but the marker stays sticky.
	assertTampered(t, store.Verify(runID), "Verify after restore")
	if _, _, err := store.Begin(testTaskID, testHash, testVersion); !errors.Is(err, ErrTampered) {
		t.Fatalf("Begin after restore: err = %v, want ErrTampered", err)
	}
}

// NFR-010 directionality: deleting the whole core/ directory is the same
// integrity violation class as flipping a byte. Verify must fail closed with
// ErrTampered and the sticky marker must survive a full restore.
func TestDeleteCoreDirTamperedSticky(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	coreDir := filepath.Join(root, "runs", runID, "core")
	original := map[string][]byte{}
	for _, name := range []string{"task.json", "evidence.json", "result.json"} {
		original[name] = mustRead(t, filepath.Join(coreDir, name))
	}
	if err := os.RemoveAll(coreDir); err != nil {
		t.Fatalf("remove core dir: %v", err)
	}

	err := store.Verify(runID)
	assertTampered(t, err, "Verify after core/ deletion")
	var marker tamperedMarker
	if err := decodeStrict(mustRead(t, filepath.Join(root, "runs", runID, "tampered.json")), &marker); err != nil {
		t.Fatalf("parse tampered marker: %v", err)
	}
	if marker.Reason != "core_dir_missing" {
		t.Fatalf("tamper reason = %q, want %q", marker.Reason, "core_dir_missing")
	}

	// Restore byte-identical content: the marker is sticky, no automatic path
	// may clear it.
	if err := os.MkdirAll(coreDir, 0o700); err != nil {
		t.Fatalf("recreate core dir: %v", err)
	}
	for name, raw := range original {
		if err := os.WriteFile(filepath.Join(coreDir, name), raw, 0o600); err != nil {
			t.Fatalf("restore %s: %v", name, err)
		}
	}
	assertTampered(t, store.Verify(runID), "Verify after restore")
	if _, _, err := store.Begin(testTaskID, testHash, testVersion); !errors.Is(err, ErrTampered) {
		t.Fatalf("Begin after restore: err = %v, want ErrTampered", err)
	}
}

// Deleting advisory-staging/ under a probe-complete run is tampered too: the
// directory is part of the run skeleton, so its loss can never be repaired
// silently. Same sticky semantics as the core/ case.
func TestDeleteStagingDirTamperedSticky(t *testing.T) {
	store, root := openStore(t)
	_, runID := probeRun(t, store)
	stagingDir := filepath.Join(root, "runs", runID, "advisory-staging")
	if err := os.RemoveAll(stagingDir); err != nil {
		t.Fatalf("remove staging dir: %v", err)
	}

	err := store.Verify(runID)
	assertTampered(t, err, "Verify after staging deletion")
	var marker tamperedMarker
	if err := decodeStrict(mustRead(t, filepath.Join(root, "runs", runID, "tampered.json")), &marker); err != nil {
		t.Fatalf("parse tampered marker: %v", err)
	}
	if marker.Reason != "advisory_staging_dir_missing" {
		t.Fatalf("tamper reason = %q, want %q", marker.Reason, "advisory_staging_dir_missing")
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		t.Fatalf("restore staging dir: %v", err)
	}
	assertTampered(t, store.Verify(runID), "Verify after restore")
}

// A run whose core manifest vanished under a probe-complete marker is
// tampered, and the audit reason must describe the actual violation (manifest
// missing with the marker present) rather than the inverse.
func TestMissingManifestWithProbeCompleteAuditsAccurately(t *testing.T) {
	store, root := openStore(t)
	_, runID := probeRun(t, store)
	if err := os.Remove(filepath.Join(root, "runs", runID, "core-manifest.json")); err != nil {
		t.Fatalf("remove manifest: %v", err)
	}
	assertTampered(t, store.Verify(runID), "Verify with missing manifest")
	var marker tamperedMarker
	if err := decodeStrict(mustRead(t, filepath.Join(root, "runs", runID, "tampered.json")), &marker); err != nil {
		t.Fatalf("parse tampered marker: %v", err)
	}
	if marker.Reason != "core_manifest_missing_with_probe_complete" {
		t.Fatalf("tamper reason = %q, want %q", marker.Reason, "core_manifest_missing_with_probe_complete")
	}
}

// Only a forced new run may proceed after tampering; the old run and an audit
// record with the reason must be preserved.
func TestForceNewRunAfterTamperPreservesOldAndAudits(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)
	flipByte(t, filepath.Join(root, "runs", runID, "core/result.json"), 100)
	assertTampered(t, store.Verify(runID), "Verify")

	forced, err := store.ForceNewRun(testTaskID, testHash, testVersion, "INC-1234")
	if err != nil {
		t.Fatalf("ForceNewRun: %v", err)
	}
	if forced.ID() == runID {
		t.Fatalf("forced run id equals tampered run id %q", runID)
	}
	// Old run directory is preserved untouched.
	if _, err := os.Stat(filepath.Join(root, "runs", runID, "completion.json")); err != nil {
		t.Fatalf("old run not preserved: %v", err)
	}
	// Audit record in the new run records the reason and the superseded run.
	var record forceRecord
	if err := decodeStrict(mustRead(t, filepath.Join(root, "runs", forced.ID(), "force.json")), &record); err != nil {
		t.Fatalf("parse force record: %v", err)
	}
	if record.Reason != "INC-1234" || record.SupersededRunID != runID {
		t.Fatalf("force record = %+v, want reason INC-1234 superseding %s", record, runID)
	}
	// The new run is a normal fresh run: core can be written and completed.
	task, evidence, result := coreFixtures(t, forced.ID())
	if err := forced.WriteCore(task, evidence, result); err != nil {
		t.Fatalf("WriteCore on forced run: %v", err)
	}
	if err := forced.MarkProbeComplete(); err != nil {
		t.Fatalf("MarkProbeComplete on forced run: %v", err)
	}
	if err := forced.Finalize(FinalizeOptions{Report: testReport}); err != nil {
		t.Fatalf("Finalize on forced run: %v", err)
	}
	// Index keeps both runs for the audit trail.
	index := mustReadIndex(t, store)
	if index.CurrentRunID != forced.ID() {
		t.Fatalf("index current = %q, want %q", index.CurrentRunID, forced.ID())
	}
	foundOld := false
	for _, id := range index.Runs {
		if id == runID {
			foundOld = true
		}
	}
	if !foundOld {
		t.Fatalf("index lost the superseded run %q: %v", runID, index.Runs)
	}
}

func TestForceNewRunOnHealthyRunPreservesOld(t *testing.T) {
	store, _ := openStore(t)
	_, runID := fullRun(t, store)
	forced, err := store.ForceNewRun(testTaskID, testHash, testVersion, "re-scan request")
	if err != nil {
		t.Fatalf("ForceNewRun: %v", err)
	}
	if forced.ID() == runID {
		t.Fatal("force must always create a new run")
	}
	// Old completed run remains fully verifiable.
	if err := store.Verify(runID); err != nil {
		t.Fatalf("old run no longer verifies after force: %v", err)
	}
}

func TestForceNewRunRequiresReason(t *testing.T) {
	store, _ := openStore(t)
	cases := []string{"", "   ", strings.Repeat("x", 257), "bad\nreason"}
	for _, reason := range cases {
		if _, err := store.ForceNewRun(testTaskID, testHash, testVersion, reason); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("reason %q: err = %v, want ErrInvalidInput", reason, err)
		}
	}
}

// Markers are keyed by the runtime key: another key cannot verify the run,
// and the resulting tamper marking is visible to the original store too.
func TestFingerprintKeyIsolation(t *testing.T) {
	store, root := openStore(t)
	_, runID := fullRun(t, store)

	other, err := Open(root, otherKey())
	if err != nil {
		t.Fatalf("Open with other key: %v", err)
	}
	assertTampered(t, other.Verify(runID), "Verify under a different key")
	// The tampered marker written by the other store is sticky for the original.
	assertTampered(t, store.Verify(runID), "Verify under original key after cross-key detection")
}

// Fingerprints differ across runs even with identical content: they bind the run id.
func TestMarkerFingerprintBindsRunID(t *testing.T) {
	store, root := openStore(t)
	first, firstID := fullRun(t, store)
	_ = first
	second, err := store.ForceNewRun(testTaskID, testHash, testVersion, "fresh")
	if err != nil {
		t.Fatalf("ForceNewRun: %v", err)
	}
	task, evidence, result := coreFixtures(t, second.ID())
	if err := second.WriteCore(task, evidence, result); err != nil {
		t.Fatalf("WriteCore: %v", err)
	}
	if err := second.MarkProbeComplete(); err != nil {
		t.Fatalf("MarkProbeComplete: %v", err)
	}
	var firstMarker, secondMarker probeCompleteMarker
	if err := decodeStrict(mustRead(t, filepath.Join(root, "runs", firstID, "probe-complete.json")), &firstMarker); err != nil {
		t.Fatalf("parse first marker: %v", err)
	}
	if err := decodeStrict(mustRead(t, filepath.Join(root, "runs", second.ID(), "probe-complete.json")), &secondMarker); err != nil {
		t.Fatalf("parse second marker: %v", err)
	}
	if firstMarker.Fingerprint == secondMarker.Fingerprint {
		t.Fatal("fingerprints collide across distinct runs")
	}
}
