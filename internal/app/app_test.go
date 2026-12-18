package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	v1 "github.com/WangSongsen/reprobe/gen/go/reprobe/v1"
	"github.com/WangSongsen/reprobe/internal/artifacts"
	"google.golang.org/protobuf/encoding/protojson"
)

// fakeClient is the RPC seam double for workflow tests.
type fakeClient struct {
	evidence *v1.EvidenceBundle
	err      error
	calls    int
	lastReq  *v1.RetestRTSPWeakCredentialRequest
}

func (f *fakeClient) Retest(_ context.Context, req *v1.RetestRTSPWeakCredentialRequest) (*v1.RetestRTSPWeakCredentialResponse, error) {
	f.calls++
	f.lastReq = req
	if f.err != nil {
		return nil, f.err
	}
	// The real service binds evidence to the request run id; mirror that.
	if f.evidence != nil {
		f.evidence.RunId = req.RunId
	}
	return &v1.RetestRTSPWeakCredentialResponse{Evidence: f.evidence, AuditEventId: "evt-test"}, nil
}

func testKey() artifacts.Key {
	var key artifacts.Key
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func newEnv(t *testing.T) Env {
	t.Helper()
	root := t.TempDir()
	tasksDir := filepath.Join(root, "tasks")
	for _, d := range []string{"inbox", "processing", "done", "failed"} {
		if err := os.MkdirAll(filepath.Join(tasksDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return Env{
		TasksDir:         tasksDir,
		ArtifactsRoot:    filepath.Join(root, "artifacts"),
		KnowledgeRules:   "../../knowledge/rules.json",
		Key:              testKey(),
		EvaluatorVersion: "test",
	}
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/domain/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// claimTask drives the real dispatch flow: enqueue to the inbox, run one
// scheduler round, and expect the task to be claimed with the lease held —
// exactly the state the retest command runs in.
func claimTask(t *testing.T, env Env) []byte {
	t.Helper()
	task := fixture(t, "task.json")
	if err := os.WriteFile(filepath.Join(env.TasksDir, "inbox", "task-01.json"), task, 0o644); err != nil {
		t.Fatal(err)
	}
	dec, err := DispatchNext(t.Context(), DispatchConfig{
		TasksDir:       env.TasksDir,
		ArtifactsRoot:  env.ArtifactsRoot,
		KnowledgeRules: env.KnowledgeRules,
		Key:            env.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != "run_agent" || dec.TaskHandle != "task-01" {
		t.Fatalf("claim decision = %+v, want run_agent for task-01", dec)
	}
	return task
}

// protoEvidenceCustom builds a *v1.EvidenceBundle from the domain fixture by
// translating the wire enum names (protojson contract). The run id and the
// evidence ids are caller-chosen so tests can build independent runs whose
// evidence sets do not overlap.
func protoEvidenceCustom(t *testing.T, runID, evidenceID string, attemptIDs []string) *v1.EvidenceBundle {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/domain/evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	obj["run_id"] = runID
	obj["evidence_id"] = evidenceID
	kindMap := map[string]string{
		"anonymous":             "ATTEMPT_KIND_ANONYMOUS",
		"historical_credential": "ATTEMPT_KIND_HISTORICAL_CREDENTIAL",
		"negative_control":      "ATTEMPT_KIND_NEGATIVE_CONTROL",
	}
	outcomeMap := map[string]string{
		"accepted": "ATTEMPT_OUTCOME_ACCEPTED",
		"rejected": "ATTEMPT_OUTCOME_REJECTED",
	}
	attempts := obj["attempts"].([]any)
	for i, item := range attempts {
		a := item.(map[string]any)
		a["id"] = attemptIDs[i]
		a["kind"] = kindMap[a["kind"].(string)]
		a["outcome"] = outcomeMap[a["outcome"].(string)]
		if a["auth_scheme"] != nil {
			a["auth_scheme"] = "AUTH_SCHEME_DIGEST"
		}
		if a["error_class"] == nil {
			delete(a, "error_class")
		}
	}
	wire, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	var bundle v1.EvidenceBundle
	if err := protojson.Unmarshal(wire, &bundle); err != nil {
		t.Fatal(err)
	}
	return &bundle
}

// protoEvidence builds a *v1.EvidenceBundle from the domain fixture by
// translating the wire enum names (protojson contract).
func protoEvidence(t *testing.T, runID string) *v1.EvidenceBundle {
	return protoEvidenceCustom(t, runID, "bundle-01", []string{"ev-a", "ev-h", "ev-n"})
}

func TestRunEnqueueValidAndDuplicate(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	task := fixture(t, "task.json")
	id, err := RunEnqueue(env, task)
	if err != nil || id != "task-01" {
		t.Fatalf("enqueue = (%q, %v), want task-01", id, err)
	}
	if _, err := RunEnqueue(env, task); err == nil {
		t.Fatal("duplicate enqueue succeeded")
	}
	if _, err := RunEnqueue(env, []byte(`{"schema_version":"reprobe.task.v1"}`)); err == nil {
		t.Fatal("malformed enqueue succeeded")
	}
}

func TestRunRetestHappyPath(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	task := claimTask(t, env)
	client := &fakeClient{evidence: protoEvidence(t, "run-placeholder")}

	if err := RunRetest(t.Context(), env, client, "task-01", "lab-cam-01"); err != nil {
		t.Fatal(err)
	}
	if client.calls != 1 || client.lastReq.CredentialRef != "ref-01" || client.lastReq.Host != "lab-fixture" {
		t.Fatalf("RPC call = %d, req = %+v", client.calls, client.lastReq)
	}
	// The service rejects a probe without an authorization receipt
	// (REQUEST_INVALID, live-verified). The upstream finding id is the
	// authorization record for the retest.
	if client.lastReq.AuthorizationReceiptRef != "finding-01" {
		t.Fatalf("AuthorizationReceiptRef = %q, want finding-01 (upstream finding id)", client.lastReq.AuthorizationReceiptRef)
	}
	if client.lastReq.RunId == "" || client.lastReq.RunId == "run-placeholder" {
		t.Fatalf("request carried no real run id: %+v", client.lastReq)
	}
	runID := client.lastReq.RunId
	if _, err := os.Stat(filepath.Join(env.ArtifactsRoot, "runs", runID, "probe-complete.json")); err != nil {
		t.Fatalf("probe-complete missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.ArtifactsRoot, "state", "probe-lease.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lease not released: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.TasksDir, "processing", "task-01.json")); err != nil {
		t.Fatalf("claimed task moved unexpectedly: %v", err)
	}
	result, err := os.ReadFile(filepath.Join(env.ArtifactsRoot, "runs", runID, "core", "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(result), `"verdict":"confirmed"`) || !strings.Contains(string(result), "RTSP-AUTH-002") {
		t.Fatalf("unexpected deterministic result: %s", result)
	}
	_ = task
}

func TestRunRetestPolicyDeniedArchives(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	client := &fakeClient{err: connect.NewError(connect.CodePermissionDenied, "denied")}

	err := RunRetest(t.Context(), env, client, "task-01", "")
	if err == nil {
		t.Fatal("retest with denied client succeeded")
	}
	if _, statErr := os.Stat(filepath.Join(env.TasksDir, "failed", "task-01.json")); statErr != nil {
		t.Fatalf("denied task not archived: %v", statErr)
	}
	failures, readErr := os.ReadDir(filepath.Join(env.ArtifactsRoot, "failures"))
	if readErr != nil || len(failures) != 1 {
		t.Fatalf("failure artifact = %v (%v)", failures, readErr)
	}
	rec, readErr := os.ReadFile(filepath.Join(env.ArtifactsRoot, "failures", failures[0].Name(), "failure.json"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(rec), `"error_class":"policy_denied"`) {
		t.Fatalf("failure class wrong: %s", rec)
	}
	if strings.Contains(string(rec), "lab-fixture") || strings.Contains(string(rec), "\"message\"") {
		t.Fatalf("failure record leaked content: %s", rec)
	}
}

// TestClassifyRPCError pins the redaction contract: Connect codes map to
// fixed classes and the error text (which may carry target data) never
// influences the outcome.
func TestClassifyRPCError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		code connect.Code
		want string
	}{
		{"permission denied", connect.CodePermissionDenied, "policy_denied"},
		{"resource exhausted", connect.CodeResourceExhausted, "resource_exhausted"},
		{"deadline exceeded", connect.CodeDeadlineExceeded, "deadline_exceeded"},
		{"internal", connect.CodeInternal, "rpc_error"},
		{"unavailable", connect.CodeUnavailable, "rpc_error"},
		{"unknown", connect.CodeUnknown, "rpc_error"},
	}
	for _, tc := range cases {
		got := classifyRPCError(connect.NewError(tc.code, "target data must never leak"))
		if got != tc.want {
			t.Errorf("%s: classifyRPCError = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := classifyRPCError(errors.New("plain error")); got != "rpc_error" {
		t.Errorf("non-connect error = %q, want rpc_error", got)
	}
	if got := classifyRPCError(nil); got != "rpc_error" {
		t.Errorf("nil error = %q, want rpc_error", got)
	}
}

func TestRunRetestRejectsUnclaimedHandle(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	if err := RunRetest(t.Context(), env, &fakeClient{}, "task-01", ""); err == nil {
		t.Fatal("unclaimed handle succeeded")
	}
	if err := RunRetest(t.Context(), env, &fakeClient{}, "../etc", ""); err == nil {
		t.Fatal("traversal handle succeeded")
	}
}

// TestRunRetestRejectsResumeAndReuse pins the two-level idempotency gate at
// the app layer: a probe-complete run refuses a second probe (ActionResume)
// and a completed run refuses any retest (ActionReuse). In both cases the
// RPC client must never be called — no path may re-authenticate the target.
func TestRunRetestRejectsResumeAndReuse(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	client := &fakeClient{evidence: protoEvidence(t, "run-x")}
	if err := RunRetest(t.Context(), env, client, "task-01", ""); err != nil {
		t.Fatal(err)
	}
	runID := client.lastReq.RunId

	resume := &fakeClient{evidence: protoEvidence(t, "run-x")}
	err := RunRetest(t.Context(), env, resume, "task-01", "")
	if err == nil || !strings.Contains(err.Error(), "probe-complete") {
		t.Fatalf("resume retest = %v, want probe-complete refusal", err)
	}
	if resume.calls != 0 {
		t.Fatalf("resume retest reached the RPC client %d times", resume.calls)
	}

	if err := RunFinalize(t.Context(), env, runID, ""); err != nil {
		t.Fatal(err)
	}
	reuse := &fakeClient{evidence: protoEvidence(t, "run-x")}
	err = RunRetest(t.Context(), env, reuse, "task-01", "")
	if err == nil || !strings.Contains(err.Error(), "already completed") {
		t.Fatalf("reuse retest = %v, want completed refusal", err)
	}
	if reuse.calls != 0 {
		t.Fatalf("reuse retest reached the RPC client %d times", reuse.calls)
	}
}

// TestRunAdvisorySubmitRejectsCrossRunEvidenceRef runs two independent runs
// under one store and proves that an advisory for run B referencing run A's
// evidence ids is rejected: evidence refs are bound to their own run only.
func TestRunAdvisorySubmitRejectsCrossRunEvidenceRef(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	clientA := &fakeClient{evidence: protoEvidence(t, "run-a")}
	if err := RunRetest(t.Context(), env, clientA, "task-01", ""); err != nil {
		t.Fatal(err)
	}
	if err := RunFinalize(t.Context(), env, clientA.lastReq.RunId, ""); err != nil {
		t.Fatal(err)
	}

	// Admit a second task; drive dispatch rounds until it is claimed (the
	// first round archives the completed task-01).
	taskB := fixture(t, "task.json")
	taskB = bytes.Replace(taskB, []byte(`"task_id": "task-01"`), []byte(`"task_id": "task-02"`), 1)
	if err := os.WriteFile(filepath.Join(env.TasksDir, "inbox", "task-02.json"), taskB, 0o644); err != nil {
		t.Fatal(err)
	}
	clientB := &fakeClient{evidence: protoEvidenceCustom(t, "run-b", "bundle-02", []string{"ev-b1", "ev-b2", "ev-b3"})}
	claimed := false
	for range 3 {
		dec, err := DispatchNext(t.Context(), DispatchConfig{
			TasksDir:       env.TasksDir,
			ArtifactsRoot:  env.ArtifactsRoot,
			KnowledgeRules: env.KnowledgeRules,
			Key:            env.Key,
		})
		if err != nil {
			t.Fatal(err)
		}
		if dec.Action == "run_agent" && dec.TaskHandle == "task-02" {
			claimed = true
			break
		}
	}
	if !claimed {
		t.Fatal("task-02 was never claimed")
	}
	if err := RunRetest(t.Context(), env, clientB, "task-02", ""); err != nil {
		t.Fatal(err)
	}

	// Run A's evidence ref submitted against run B must be unknown there.
	bad := []byte(`{"schema_version":"reprobe.advisory.v1","evidence_refs":["ev-a"],"summary":"复核建议。"}`)
	if err := RunAdvisorySubmit(env, clientB.lastReq.RunId, bad); err == nil {
		t.Fatal("advisory referencing another run's evidence accepted")
	}
}

func TestRunAdvisorySubmitAndGuards(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	client := &fakeClient{evidence: protoEvidence(t, "run-x")}
	if err := RunRetest(t.Context(), env, client, "task-01", ""); err != nil {
		t.Fatal(err)
	}
	runID := client.lastReq.RunId

	valid := []byte(`{"schema_version":"reprobe.advisory.v1","evidence_refs":["ev-a","ev-h"],"summary":"复核建议：确认限流策略。"}`)
	if err := RunAdvisorySubmit(env, runID, valid); err != nil {
		t.Fatal(err)
	}
	store, err := env.Store()
	if err != nil {
		t.Fatal(err)
	}
	present, err := store.HasAdvisory(runID)
	if err != nil || !present {
		t.Fatalf("advisory not staged: (%v, %v)", present, err)
	}
	// Snapshot the core manifest: rejected advisory submissions must never
	// mutate the deterministic core.
	manifestPath := filepath.Join(env.ArtifactsRoot, "runs", runID, "core-manifest.json")
	before, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"unknown-evidence":  []byte(`{"schema_version":"reprobe.advisory.v1","evidence_refs":["ev-ghost"],"summary":"x"}`),
		"forbidden-verdict": []byte(`{"schema_version":"reprobe.advisory.v1","summary":"x","verdict":"confirmed"}`),
		"cross-run-ref":     []byte(`{"schema_version":"reprobe.advisory.v1","evidence_refs":["ev-a"],"summary":"x","run_id":"other"}`),
	} {
		if err := RunAdvisorySubmit(env, runID, bad); err == nil {
			t.Fatalf("advisory %s accepted", name)
		}
	}
	oversized := make([]byte, maxAdvisoryBytes+1)
	oversized[0] = '{'
	if err := RunAdvisorySubmit(env, runID, oversized); err == nil {
		t.Fatal("oversized advisory accepted")
	}
	after, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rejected advisory submissions mutated the core manifest")
	}
}

func TestRunFinalizeAndVerify(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	client := &fakeClient{evidence: protoEvidence(t, "run-x")}
	if err := RunRetest(t.Context(), env, client, "task-01", "lab-cam-01"); err != nil {
		t.Fatal(err)
	}
	runID := client.lastReq.RunId
	if err := RunAdvisorySubmit(env, runID, []byte(`{"schema_version":"reprobe.advisory.v1","evidence_refs":["ev-a"],"summary":"建议人工复核限流。"}`)); err != nil {
		t.Fatal(err)
	}
	if err := RunFinalize(t.Context(), env, runID, "lab-cam-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(env.ArtifactsRoot, "runs", runID, "completion.json")); err != nil {
		t.Fatalf("completion missing: %v", err)
	}
	md, err := os.ReadFile(filepath.Join(env.ArtifactsRoot, "runs", runID, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"lab-fixture", "8554", "/stream", "ref-01"} {
		if strings.Contains(string(md), forbidden) {
			t.Fatalf("report leaks %q: %s", forbidden, md)
		}
	}
	// The machine readable report is persisted alongside report.md.
	reportJSON, err := os.ReadFile(filepath.Join(env.ArtifactsRoot, "runs", runID, "report.json"))
	if err != nil {
		t.Fatalf("report.json missing after finalize: %v", err)
	}
	var machine struct {
		RunID    string `json:"run_id"`
		Verdict  string `json:"verdict"`
		Advisory *struct {
			NonAuthoritative bool `json:"non_authoritative"`
		} `json:"advisory"`
	}
	if err := json.Unmarshal(reportJSON, &machine); err != nil {
		t.Fatalf("report.json unreadable: %v", err)
	}
	if machine.RunID != runID || machine.Verdict != "confirmed" {
		t.Fatalf("report.json = %+v, want run %s verdict confirmed", machine, runID)
	}
	if machine.Advisory == nil || !machine.Advisory.NonAuthoritative {
		t.Fatalf("report.json advisory missing non_authoritative marker: %s", reportJSON)
	}
	if _, err := RunVerifyRun(t.Context(), env, runID); err != nil {
		t.Fatal(err)
	}
	// Idempotent finalize.
	if err := RunFinalize(t.Context(), env, runID, "lab-cam-01"); err != nil {
		t.Fatal(err)
	}
}

func TestRunFinalizeTamperedFailsClosed(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	client := &fakeClient{evidence: protoEvidence(t, "run-x")}
	if err := RunRetest(t.Context(), env, client, "task-01", ""); err != nil {
		t.Fatal(err)
	}
	runID := client.lastReq.RunId
	core := filepath.Join(env.ArtifactsRoot, "runs", runID, "core", "evidence.json")
	raw, err := os.ReadFile(core)
	if err != nil {
		t.Fatal(err)
	}
	raw[12] ^= 0xff
	if err := os.WriteFile(core, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunFinalize(t.Context(), env, runID, ""); err == nil {
		t.Fatal("finalize succeeded on tampered core")
	}
}

type fakeLogs struct{ lines []string }

func (f *fakeLogs) Fetch(_ context.Context, _ string) ([]string, error) { return f.lines, nil }

func TestRunAuditAttach(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	client := &fakeClient{evidence: protoEvidence(t, "run-x")}
	if err := RunRetest(t.Context(), env, client, "task-01", ""); err != nil {
		t.Fatal(err)
	}
	runID := client.lastReq.RunId
	if err := RunFinalize(t.Context(), env, runID, ""); err != nil {
		t.Fatal(err)
	}
	if err := RunAuditAttach(t.Context(), env, runID, &fakeLogs{lines: []string{"access-line-1"}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(auditManifestPath(env, runID))
	if err != nil {
		t.Fatal(err)
	}
	var manifest auditManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.LogRefs) != 1 || !strings.HasPrefix(manifest.LogRefs[0].LineHash, "sha256:") {
		t.Fatalf("log refs = %+v", manifest.LogRefs)
	}
}

// TestRetestRequestCarriesNoSecrets pins the request surface: the RPC may
// carry the credential reference but never credential values.
func TestRetestRequestCarriesNoSecrets(t *testing.T) {
	t.Parallel()
	env := newEnv(t)
	claimTask(t, env)
	client := &fakeClient{evidence: protoEvidence(t, "run-x")}
	if err := RunRetest(t.Context(), env, client, "task-01", ""); err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(client.lastReq)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"admin", "password", "SECRET"} {
		if strings.Contains(string(wire), forbidden) {
			t.Fatalf("request leaks %q: %s", forbidden, wire)
		}
	}
}
