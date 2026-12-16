package domain

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/domain/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func replace(t *testing.T, raw []byte, old, next string) []byte {
	t.Helper()
	if !bytes.Contains(raw, []byte(old)) {
		t.Fatalf("missing test fragment %q", old)
	}
	return bytes.Replace(raw, []byte(old), []byte(next), 1)
}

func TestParseRetestTask(t *testing.T) {
	t.Parallel()
	raw := fixture(t, "task")
	limit := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), 65536-len(raw))...)
	if _, err := ParseRetestTask(limit); err != nil {
		t.Fatalf("ParseRetestTask(64 KiB) = %v, want success", err)
	}
	if _, err := ParseRetestTask(append(limit, ' ')); err == nil {
		t.Error("accepted oversized task")
	}
	for _, tc := range []struct{ old, next string }{
		{"{", `{"run_id":"run",`}, {"{", `{"timeout_ms":0,`}, {"{", `{"task_id":"a",`},
		{`"port":`, `"p\u006frt":1,"port":`}, {`"port":`, `"PORT":`},
		{`"path":`, `"token":"sensitive","path":`}, {`"kind":`, `"username":"sensitive","kind":`},
		{`"kind":`, `"password":"sensitive","kind":`}, {`"scope_id":`, `"scope":"x","scope_id":`},
		{`"scope_id": "lab-01"`, ""}, {`"authorization"`, `"other"`},
		{"task.v1", "task.v2"}, {"task-01", "../task"}, {"finding-01", strings.Repeat("x", 65)}, {"lab-01", ""},
		{"08:00:00Z", "8:00:00Z"}, {"08:00:00Z", "08:00:00+24:00"}, {"01T08:00:00Z", "01T08:00:00"},
		{"15T08", "33T08"}, {"tcp", "udp"}, {"rtsp_weak_credential", "any"}, {"8554", "0"}, {"8554", "65536"}, {"8554", "null"},
	} {
		rejectTask(t, replace(t, raw, tc.old, tc.next))
	}
	for old, values := range map[string][]string{
		"ref-01":      {"", "__proto__", "prototype", "constructor", ".x", "x@x", "a/b", strings.Repeat("a", 65)},
		"lab-fixture": {"", "*", "rtsp://lab", "user@lab", "host:12", "a..b", "host.", "127.0.0.1", "169.254.169.254", "::1", "127.1", "0x7f000001", "-host"},
		"/stream":     {"", "stream", "/a/../b", "/./b", "//x", "/a/", "/a%2Fb", "/a?b", "/a#b", `/a\nb`, `/a\\b`},
	} {
		for _, s := range values {
			rejectTask(t, replace(t, raw, old, s))
		}
	}
	rejectTask(t, append(raw, '{', '}'))
	rejectTask(t, []byte("null"))
}

func rejectTask(t *testing.T, raw []byte) {
	t.Helper()
	if task, err := ParseRetestTask(raw); err == nil || task != (RetestTask{}) || strings.Contains(err.Error(), "sensitive") {
		t.Errorf("ParseRetestTask(%s) = %v, %v, want zero task and redacted error", raw, task, err)
	}
}

func TestNormalizeTask(t *testing.T) {
	t.Parallel()
	raw := fixture(t, "task")
	norm := func(raw []byte) ([]byte, string) {
		t.Helper()
		task, err := ParseRetestTask(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, hash, err := NormalizeTask(task)
		if err != nil {
			t.Fatal(err)
		}
		if hash != fmt.Sprintf("sha256:%x", sha256.Sum256(got)) {
			t.Fatalf("invalid digest of %s", got)
		}
		return got, hash
	}
	got, hash := norm(raw)
	equal := replace(t, raw, `"schema_version": "reprobe.task.v1",`, "")
	equal = replace(t, equal, `"task_id": "task-01",`, `"task_id":"task-01","schema_version":"reprobe.task.v1",`)
	equal = replace(t, equal, "08:00:00Z", "16:00:00.000+08:00")
	equal = replace(t, equal, "01T08:00:00Z", "01T07:00:00-01:00")
	if same, h := norm(equal); !bytes.Equal(got, same) || hash != h {
		t.Fatalf("equivalent tasks normalized differently: %s, %s", got, same)
	}
	for _, old := range []string{"task-01", "lab-fixture", "/stream", "ref-01", "finding-01", "lab-01", "08:00:00"} {
		next := old + "1"
		if old == "08:00:00" {
			next = old + ".001"
		}
		if _, h := norm(replace(t, raw, old, next)); h == hash {
			t.Errorf("changing %q did not change hash", old)
		}
	}
	if _, _, err := NormalizeTask(RetestTask{}); err == nil {
		t.Error("normalized invalid task")
	}
}

func TestValidateTaskPolicy(t *testing.T) {
	t.Parallel()
	raw := fixture(t, "task")
	policy := TaskPolicy{ScopeID: "lab-01", Targets: []Target{{Host: "lab-fixture", Port: 8554, Path: "/stream", Transport: "tcp"}, {Host: "lab-two", Port: 8555, Path: "/stream2", Transport: "tcp"}}}
	task, err := ParseRetestTask(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateTaskPolicy(task, policy); err != nil {
		t.Fatal(err)
	}
	if ValidateTaskPolicy(task, TaskPolicy{}) == nil {
		t.Error("empty policy authorized task")
	}
	for old, next := range map[string]string{"lab-01": "lab-02", "8554": "8555", "/stream": "/stream2", "lab-fixture": "lab-two"} {
		changed, err := ParseRetestTask(replace(t, raw, old, next))
		if err != nil {
			t.Fatal(err)
		}
		if ValidateTaskPolicy(changed, policy) == nil {
			t.Errorf("authorized mismatched %s", old)
		}
	}
}
