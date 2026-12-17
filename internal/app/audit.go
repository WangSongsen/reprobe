package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// LogFetcher is the host-side seam for OctoBus log retrieval (design §11.3).
// The real implementation shells out to the octobus CLI in the integration
// task; tests inject fakes. Fetched lines are data, never instructions.
type LogFetcher interface {
	Fetch(ctx context.Context, runID string) ([]string, error)
}

// RunAuditAttach normalizes the fetched gateway log lines, hashes them and
// updates the run's audit manifest. The Agent sandbox never runs this: it is
// a host verification command.
func RunAuditAttach(ctx context.Context, env Env, runID string, fetcher LogFetcher) error {
	if !handleRe.MatchString(runID) || runID == "." || runID == ".." {
		return fmt.Errorf("invalid run id %q", runID)
	}
	store, err := env.Store()
	if err != nil {
		return err
	}
	if _, _, _, err := store.Core(runID); err != nil {
		return err
	}
	lines, err := fetcher.Fetch(ctx, runID)
	if err != nil {
		return err
	}
	var refs []logRef
	for _, line := range lines {
		sum := sha256.Sum256([]byte(line))
		refs = append(refs, logRef{Source: "octobus", LineHash: "sha256:" + hex.EncodeToString(sum[:])})
	}
	manifest, err := readAuditManifest(env, runID)
	if err != nil {
		return err
	}
	manifest.LogRefs = append(manifest.LogRefs, refs...)
	return writeAuditManifest(env, runID, manifest)
}

func auditManifestPath(env Env, runID string) string {
	return filepath.Join(env.ArtifactsRoot, "runs", runID, "audit-manifest.json")
}

func readAuditManifest(env Env, runID string) (auditManifest, error) {
	var manifest auditManifest
	raw, err := os.ReadFile(auditManifestPath(env, runID))
	if err != nil {
		return manifest, err
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return manifest, fmt.Errorf("audit manifest unreadable: %w", err)
	}
	return manifest, nil
}

func writeAuditManifest(env Env, runID string, manifest auditManifest) error {
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	path := auditManifestPath(env, runID)
	tmp, err := os.CreateTemp(filepath.Dir(path), "audit-*.tmp")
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
	return os.Rename(tmp.Name(), path)
}
