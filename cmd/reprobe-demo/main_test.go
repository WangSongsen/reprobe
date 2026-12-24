package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// TestDemo checks local report generation and rejects invalid fixture data.
func TestDemo(t *testing.T) {
	repo := os.DirFS("../..")
	evidence, err := fs.ReadFile(repo, "tests/fixtures/domain/evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	task, err := fs.ReadFile(repo, "tests/fixtures/domain/task.json")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := fs.ReadFile(repo, "knowledge/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		path    string
		data    []byte
		wantErr string
	}{
		{name: "valid"},
		{name: "missing task", path: "tests/fixtures/domain/task.json", wantErr: "read synthetic task"},
		{name: "bad task", path: "tests/fixtures/domain/task.json", data: []byte("{}"), wantErr: "validate synthetic task"},
		{name: "missing evidence", path: "tests/fixtures/domain/evidence.json", wantErr: "read synthetic evidence"},
		{
			name: "mismatched run", path: "tests/fixtures/domain/evidence.json",
			data:    bytes.Replace(evidence, []byte("run-01"), []byte("elsewhere"), 1),
			wantErr: "validate synthetic evidence",
		},
		{name: "missing rules", path: "knowledge/rules.json", wantErr: "read rules"},
		{name: "bad rules", path: "knowledge/rules.json", data: []byte("{}"), wantErr: "load rules"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := fstest.MapFS{
				"tests/fixtures/domain/task.json":     {Data: task},
				"tests/fixtures/domain/evidence.json": {Data: evidence},
				"knowledge/rules.json":                {Data: rules},
			}
			if tc.path != "" {
				if tc.data == nil {
					delete(files, tc.path)
				} else {
					files[tc.path] = &fstest.MapFile{Data: tc.data}
				}
			}
			parent := t.TempDir()
			var stdout bytes.Buffer
			err := run(files, parent, &stdout)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got %v, want %q", err, tc.wantErr)
				}
				entries, listErr := os.ReadDir(parent)
				if listErr != nil || len(entries) != 0 || stdout.Len() != 0 {
					t.Fatalf("invalid fixture produced output: entries=%v, error=%v", entries, listErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			dir := strings.TrimSpace(stdout.String())
			raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Verdict     string   `json:"verdict"`
				Refs        []string `json:"evidence_refs"`
				Limitations []string `json:"limitations"`
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if got.Verdict != "confirmed" || strings.Join(got.Refs, ",") != "ev-a,ev-h,ev-n" ||
				!strings.Contains(strings.Join(got.Limitations, " "), "合成") {
				t.Fatalf("unexpected report fields: %+v", got)
			}
			markdown, err := os.ReadFile(filepath.Join(dir, "report.md"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(markdown, []byte("> 合成数据")) ||
				bytes.Contains(markdown, []byte("lab-fixture")) || bytes.Contains(raw, []byte("ref-01")) {
				t.Fatal("report lacks a synthetic-data label or exposes fixture input")
			}
		})
	}
}
