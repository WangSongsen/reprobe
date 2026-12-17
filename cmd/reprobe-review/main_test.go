package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

// TestRunReviewsPinnedFixtures verifies the entire CLI result contract.
func TestRunReviewsPinnedFixtures(t *testing.T) {
	dir := copyFixtures(t)
	var stdout, stderr bytes.Buffer
	runID := "a" + strings.Repeat("-", 63)
	if code := run(reviewArgs(dir, runID, "bundle-01"), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("run returned %d, stderr %q", code, &stderr)
	}

	var actual map[string]any
	decoder := json.NewDecoder(&stdout)
	if err := decoder.Decode(&actual); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		t.Fatalf("expected exactly one JSON object, got %v after the first", err)
	}
	want := map[string]any{
		"runId": runID, "evidenceId": "bundle-01", "evidenceRunId": "run-01",
		"verdict": "confirmed", "reasonCode": "HISTORICAL_ACCEPTED_CONTROL_REJECTED",
		"evidenceRefs": []any{"ev-a", "ev-h", "ev-n"}, "ruleIds": []any{"RTSP-AUTH-002"},
		"knowledgeVersion": "1.0.0", "synthetic": true,
	}
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("result = %#v, want %#v", actual, want)
	}
}

// TestRunRejectsInvalidRequests ensures request validation precedes file I/O.
func TestRunRejectsInvalidRequests(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	tests := map[string][]string{
		"unknown bundle":     reviewArgs(missing, "review-01", "bundle-02"),
		"traversal bundle":   reviewArgs(missing, "review-01", "../bundle-01"),
		"empty run ID":       reviewArgs(missing, "", "bundle-01"),
		"invalid first byte": reviewArgs(missing, "-review-01", "bundle-01"),
		"uppercase run ID":   reviewArgs(missing, "Review-01", "bundle-01"),
		"oversized run ID":   reviewArgs(missing, strings.Repeat("a", 65), "bundle-01"),
		"empty fixture dir":  reviewArgs("", "review-01", "bundle-01"),
		"unknown option":     append(reviewArgs(missing, "review-01", "bundle-01"), "--unexpected-input"),
		"positional input":   append(reviewArgs(missing, "review-01", "bundle-01"), "unexpected-input"),
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			checkFailure(t, args, 2, "INVALID_REQUEST\n")
		})
	}
}

// TestRunRejectsDuplicateFlags verifies that later values never override earlier input.
func TestRunRejectsDuplicateFlags(t *testing.T) {
	dir := copyFixtures(t)
	base := reviewArgs(dir, "review-01", "bundle-01")
	tests := map[string][]string{
		"fixture directory": {"--fixture-dir", ""},
		"review ID":         {"--run-id", "-invalid"},
		"evidence ID":       {"--evidence-id=../bundle-01"},
		"same value":        {"--evidence-id", "bundle-01"},
	}
	for name, prefix := range tests {
		t.Run(name, func(t *testing.T) {
			checkFailure(t, append(prefix, base...), 2, "INVALID_REQUEST\n")
		})
	}
}

// TestRunRejectsValidFixtureMutations verifies that schema validity never replaces pinning.
func TestRunRejectsValidFixtureMutations(t *testing.T) {
	tests := []struct {
		file, before, after string
		parse               func([]byte) error
	}{
		{"task.json", "{\n", "{ ", func(raw []byte) error {
			_, err := domain.ParseRetestTask(raw)
			return err
		}},
		{"evidence.json", `"latency_ms": 12`, `"latency_ms": 13`, func(raw []byte) error {
			_, err := domain.ParseEvidenceBundle(raw, "run-01")
			return err
		}},
		{"rules.json", `"knowledge_version": "1.0.0"`, `"knowledge_version": "1.0.1"`, func(raw []byte) error {
			_, err := evaluator.LoadRuleSet(raw)
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			dir := copyFixtures(t)
			path := filepath.Join(dir, tt.file)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			mutated := bytes.Replace(original, []byte(tt.before), []byte(tt.after), 1)
			if bytes.Equal(original, mutated) || len(original) != len(mutated) {
				t.Fatal("test fixture was not changed in place")
			}
			if err := tt.parse(mutated); err != nil {
				t.Fatalf("mutated fixture must still pass validation: %v", err)
			}
			if err := os.WriteFile(path, mutated, 0600); err != nil {
				t.Fatal(err)
			}
			checkFailure(t, reviewArgs(dir, "review-01", "bundle-01"), 3, "FIXTURE_INTEGRITY\n")
		})
	}
}

// TestRunRejectsUnsafeFixtureFiles verifies file type and size checks.
func TestRunRejectsUnsafeFixtureFiles(t *testing.T) {
	dir := copyFixtures(t)
	args := reviewArgs(dir, "review-01", "bundle-01")
	path := filepath.Join(dir, "task.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	checkFailure(t, args, 3, "FIXTURE_UNREADABLE\n")

	original, err := filepath.Abs("../../tests/fixtures/domain/task.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, path); err != nil {
		t.Fatal(err)
	}
	checkFailure(t, args, 3, "FIXTURE_UNREADABLE\n")

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, (256<<10)+1), 0600); err != nil {
		t.Fatal(err)
	}
	checkFailure(t, args, 3, "FIXTURE_UNREADABLE\n")
}

// TestRunHandlesOutputFailure checks that output errors produce a sanitized status.
func TestRunHandlesOutputFailure(t *testing.T) {
	var stderr bytes.Buffer
	code := run(reviewArgs(copyFixtures(t), "review-01", "bundle-01"), failedWriter{}, &stderr)
	if code != 3 || stderr.String() != "RESULT_WRITE_FAILED\n" {
		t.Fatalf("run returned %d, stderr %q", code, &stderr)
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func reviewArgs(dir, runID, evidenceID string) []string {
	return []string{"--fixture-dir", dir, "--run-id", runID, "--evidence-id", evidenceID}
}

func checkFailure(t *testing.T, args []string, wantExit int, wantStderr string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != wantExit || stdout.Len() != 0 || stderr.String() != wantStderr {
		t.Fatalf("run returned %d, stdout %q, stderr %q; want %d, empty stdout, stderr %q",
			code, &stdout, &stderr, wantExit, wantStderr)
	}
}

func copyFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, source := range map[string]string{
		"task.json":     "../../tests/fixtures/domain/task.json",
		"evidence.json": "../../tests/fixtures/domain/evidence.json",
		"rules.json":    "../../knowledge/rules.json",
	} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
