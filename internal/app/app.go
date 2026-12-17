// Package app wires the deterministic use cases to the outside world:
// filesystem roots, the runtime HMAC key and CLI flags. It keeps command
// shells thin and never touches the target network.
package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/dispatcher"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

// Env bundles the CLI-resolved inputs shared by every use case.
type Env struct {
	TasksDir         string
	ArtifactsRoot    string
	KnowledgeRules   string
	Key              artifacts.Key
	EvaluatorVersion string
}

// Rules loads and validates the machine-readable knowledge pack.
func (e Env) Rules() (*evaluator.RuleSet, error) {
	raw, err := os.ReadFile(e.KnowledgeRules)
	if err != nil {
		return nil, fmt.Errorf("read knowledge rules: %w", err)
	}
	rules, err := evaluator.LoadRuleSet(raw)
	if err != nil {
		return nil, fmt.Errorf("load knowledge rules: %w", err)
	}
	return rules, nil
}

// Store opens the artifact store with the runtime HMAC key.
func (e Env) Store() (*artifacts.Store, error) {
	store, err := artifacts.Open(e.ArtifactsRoot, e.Key)
	if err != nil {
		return nil, fmt.Errorf("open artifact store: %w", err)
	}
	return store, nil
}

// Dispatcher opens the deterministic scheduler cell over the same state.
func (e Env) Dispatcher(store *artifacts.Store, version string) (*dispatcher.Dispatcher, error) {
	return dispatcher.New(dispatcher.Config{
		TasksDir:         e.TasksDir,
		StateDir:         filepath.Join(e.ArtifactsRoot, "state"),
		Store:            store,
		KnowledgeVersion: version,
	})
}

// MoveTaskToFailed archives a claimed task after a pre-probe failure and
// must only be called while the probe lease is held by this process.
func (e Env) MoveTaskToFailed(handle string) error {
	src := filepath.Join(e.TasksDir, "processing", handle+".json")
	dst := filepath.Join(e.TasksDir, "failed", handle+".json")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create failed dir: %w", err)
	}
	if err := os.Rename(src, dst); err != nil {
		return fmt.Errorf("archive task %s: %w", handle, err)
	}
	return nil
}

// failureRecord is the redacted failure artifact (design §11.1). It never
// echoes task content, RPC error text or target data.
type failureRecord struct {
	SchemaVersion string `json:"schema_version"`
	FailureID     string `json:"failure_id"`
	TaskID        string `json:"task_id,omitempty"`
	RunID         string `json:"run_id,omitempty"`
	ErrorClass    string `json:"error_class"`
	At            string `json:"at"`
}

// WriteFailureArtifact persists a redacted failure record under
// artifacts/failures/<id>/failure.json.
func (e Env) WriteFailureArtifact(taskID, runID, errorClass, at string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := "fail-" + hex.EncodeToString(buf)
	rec := failureRecord{
		SchemaVersion: "reprobe.failure.v1",
		FailureID:     id,
		TaskID:        taskID,
		RunID:         runID,
		ErrorClass:    errorClass,
		At:            at,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(e.ArtifactsRoot, "failures", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create failure dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "failure-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create failure record: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return "", fmt.Errorf("write failure record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close failure record: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, "failure.json")); err != nil {
		return "", fmt.Errorf("commit failure record: %w", err)
	}
	return id, nil
}
