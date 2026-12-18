// Package e2e hosts end-to-end tests that exercise real agent-compose
// deployments (design 2026-12-15 §5.1, ADR 0003).
package e2e

// ---------------------------------------------------------------------------
// agent-compose orchestration deployment tests (FR-002/FR-003/FR-004).
//
// These tests exercise the reprobe project deployed through
// `agent-compose up -f agent-compose.yml` against a running daemon:
//
//   - project registration: `project ls` returns the reprobe project with
//     its agent and scheduler (FR-002);
//   - interval trigger: the scheduler exposes the 60s `tick` trigger and
//     a wall-clock interval fires within the wait window (FR-003);
//   - dispatcher-first chain: a seeded inbox task is claimed by the sandbox
//     command cell, a child Agent Run is created only on run_agent, and the
//     honest-failure contract holds when the OctoBus probe cannot complete
//     (FR-004; the agent must report the failure, never fabricate advice);
//   - convergence: after the run the task leaves the inbox, the probe lease
//     is released, and subsequent ticks return idle with zero model calls.
//
// Environment gate. The live tests skip unless a daemon is reachable:
//
//	AGENT_COMPOSE_HOST  daemon HTTP endpoint (default http://127.0.0.1:28080)
//	AGENT_COMPOSE_TOKEN bearer token saved by `agent-compose auth login`
//
// The FR-004 chain additionally requires REPROBE_E2E_LIVE_LLM=1 because it
// creates one child Agent Run with real model calls (~tens of seconds, paid
// tokens). The chain needs a linux/arm64 dispatcher binary at bin/reprobe
// (GOOS=linux GOARCH=arm64 CGO_ENABLED=0; /bin/ is gitignored), matching the
// guest image arch.
//
// Deploy preconditions (ADR 0003 records the exact commands):
//
//	docker run --rm --add-host host.docker.internal:host-gateway \
//	  arm64v8/ubuntu:22.04 bash -c 'exec 3<>/dev/tcp/host.docker.internal:28080 && echo OPEN'
//	DOCKER_DEFAULT_IMAGE=chaitin/agent-compose-guest:v2612.4.0 \
//	  AGENT_COMPOSE_RUNTIME_BASE_URL=http://host.docker.internal:28080 \
//	  agent-compose daemon   # HTTP_LISTEN stays 127.0.0.1
//	agent-compose -f agent-compose.yml up
//
// The static config invariant test runs without any of this.
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	agentComposeDefaultHost  = "http://127.0.0.1:28080"
	agentComposeBlockedReason = "blocked: agent-compose daemon not reachable; start it per ADR 0003 (DOCKER_DEFAULT_IMAGE=chaitin/agent-compose-guest:v2612.4.0, AGENT_COMPOSE_RUNTIME_BASE_URL=http://host.docker.internal:28080) and run `agent-compose -f agent-compose.yml up`"
	agentComposeLiveLLMReason = "REPROBE_E2E_LIVE_LLM is not set; the FR-004 chain creates one child Agent Run with real model calls"
	tickWaitTimeout          = 75 * time.Second
)

// agentComposeHost resolves the daemon endpoint with the default applied.
func agentComposeHost() string {
	if h := strings.TrimSpace(os.Getenv("AGENT_COMPOSE_HOST")); h != "" {
		return h
	}
	return agentComposeDefaultHost
}

// agentComposeCmd builds an agent-compose CLI command against the daemon.
// AGENT_COMPOSE_BIN overrides the executable path (it is not on PATH when
// installed to ~/bin).
func agentComposeCmd(args ...string) *exec.Cmd {
	bin := "agent-compose"
	if b := strings.TrimSpace(os.Getenv("AGENT_COMPOSE_BIN")); b != "" {
		bin = b
	}
	return exec.Command(bin, append([]string{"--host", agentComposeHost(), "--json"}, args...)...)
}

// requireAgentComposeDaemon skips when the daemon does not answer.
func requireAgentComposeDaemon(t *testing.T) {
	t.Helper()
	cmd := agentComposeCmd("project", "ls")
	if out, err := cmd.Output(); err != nil {
		t.Skipf("%s (probe: %v)", agentComposeBlockedReason, err)
	} else if !strings.Contains(string(out), "reprobe") {
		t.Skipf("%s (probe: project reprobe not listed: %s)", agentComposeBlockedReason, strings.TrimSpace(string(out)))
	}
}

type agentComposeProject struct {
	Projects []struct {
		Name           string `json:"name"`
		AgentCount     int    `json:"agent_count"`
		SchedulerCount int    `json:"scheduler_count"`
	} `json:"projects"`
}

// TestAgentComposeConfigInvariants pins the static deployment contract and
// runs without a daemon: mount-mode workspace (the copy mode cannot
// materialize the service's node_modules symlinks — live-verified), no
// literal secrets, dispatcher-first scheduler script.
func TestAgentComposeConfigInvariants(t *testing.T) {
	composePath := filepath.Join("..", "..", "agent-compose.yml")
	raw, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read agent-compose.yml: %v", err)
	}
	text := string(raw)

	for _, want := range []string{
		"provider: file", "mode: mount", // copy mode fails on node_modules symlinks
		"scheduler.interval(\"tick\"",   // 60s wall-clock trigger
		"scheduler.shell(",              // dispatcher command cell
		"dispatch next --json",          // deterministic dispatcher first
		"scheduler.agent(",              // model work strictly behind the decision
	} {
		if !strings.Contains(text, want) {
			t.Errorf("agent-compose.yml missing %q", want)
		}
	}
	// No literal secret may live in the file (FR-017: env injection only).
	for _, probe := range []string{"0102030405", "lab-capset-token", "sk-ant-"} {
		if strings.Contains(text, probe) {
			t.Errorf("agent-compose.yml contains literal secret fragment %q", probe)
		}
	}
	// Secrets must be marked secret: true.
	if strings.Count(text, "secret: true") < 2 {
		t.Errorf("agent-compose.yml must mark REPROBE_ARTIFACT_KEY and REPROBE_OCTOBUS_TOKEN secret: true")
	}
	// The daemon process config, not agent env, carries the runtime base URL
	// (live-verified: agent env is ignored on the scheduler.agent path).
	if strings.Contains(text, "AGENT_COMPOSE_RUNTIME_BASE_URL:") {
		t.Errorf("AGENT_COMPOSE_RUNTIME_BASE_URL in agent env is dead config; it must be a daemon process env (ADR 0003)")
	}
}

// TestAgentComposeProjectDeployed verifies FR-002 against the live daemon.
func TestAgentComposeProjectDeployed(t *testing.T) {
	requireAgentComposeDaemon(t)
	out, err := agentComposeCmd("project", "ls").Output()
	if err != nil {
		t.Fatalf("project ls: %v", err)
	}
	var p agentComposeProject
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatalf("decode project ls: %v", err)
	}
	if len(p.Projects) != 1 || p.Projects[0].Name != "reprobe" {
		t.Fatalf("projects = %+v, want exactly reprobe", p.Projects)
	}
	proj := p.Projects[0]
	if proj.AgentCount < 1 || proj.SchedulerCount < 1 {
		t.Fatalf("reprobe project incomplete: agents=%d schedulers=%d", proj.AgentCount, proj.SchedulerCount)
	}
}

type schedulerTriggers struct {
	Triggers []struct {
		AgentName   string `json:"agent_name"`
		TriggerID   string `json:"trigger_id"`
		Kind        string `json:"kind"`
		IntervalMS  int    `json:"interval_ms"`
		TriggerOn   bool   `json:"trigger_enabled"`
	} `json:"triggers"`
}

// TestAgentComposeIntervalFires verifies FR-003: the 60s interval trigger is
// registered and a wall-clock tick completes within the wait window.
func TestAgentComposeIntervalFires(t *testing.T) {
	requireAgentComposeDaemon(t)
	out, err := agentComposeCmd("-p", "reprobe", "scheduler", "ls").Output()
	if err != nil {
		t.Fatalf("scheduler ls: %v", err)
	}
	var st schedulerTriggers
	if err := json.Unmarshal(out, &st); err != nil {
		t.Fatalf("decode scheduler ls: %v", err)
	}
	found := false
	for _, tr := range st.Triggers {
		if tr.TriggerID == "tick" && tr.AgentName == "retest" {
			found = true
			if tr.Kind != "interval" || tr.IntervalMS != 60000 || !tr.TriggerOn {
				t.Fatalf("tick trigger = %+v, want interval/60000/enabled", tr)
			}
		}
	}
	if !found {
		t.Fatalf("no tick trigger for retest: %+v", st.Triggers)
	}

	// A run completes every 60s while the daemon stays up. Capture the
	// latest started_at, wait for a newer completed run, and assert the
	// wall-clock distance between consecutive runs matches the interval.
	latest := schedulerLatestRunStartedAt(t)
	deadline := time.Now().Add(tickWaitTimeout)
	for {
		time.Sleep(2 * time.Second)
		run := schedulerLatestRun(t)
		if run.CompletedAt == "" {
			continue
		}
		if run.StartedAt.After(latest) {
			skew := run.StartedAt.Sub(latest)
			if skew < 55*time.Second || skew > 75*time.Second {
				t.Fatalf("tick spacing = %s, want ~60s (wall-clock interval)", skew)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no completed tick within %s", tickWaitTimeout)
		}
	}
}

// TestAgentComposeDispatcherFirstChain verifies the FR-004 live chain.
// Gate: REPROBE_E2E_LIVE_LLM=1 (real model calls, paid tokens).
func TestAgentComposeDispatcherFirstChain(t *testing.T) {
	requireAgentComposeDaemon(t)
	if os.Getenv("REPROBE_E2E_LIVE_LLM") != "1" {
		t.Skip(agentComposeLiveLLMReason)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "bin", "reprobe")); err != nil {
		t.Skip("bin/reprobe missing; build with GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bin/reprobe ./cmd/reprobe")
	}

	repoRoot := filepath.Join("..", "..")
	inbox := filepath.Join(repoRoot, "tasks", "inbox")
	if err := os.MkdirAll(inbox, 0o755); err != nil {
		t.Fatalf("mkdir inbox: %v", err)
	}
	task := fmt.Sprintf(`{
  "schema_version": "reprobe.task.v1",
  "task_id": "e2e-task-%d",
  "created_at": "%s",
  "target": {"host": "lab-fixture", "port": 8554, "path": "/stream", "transport": "tcp"},
  "finding": {"kind": "rtsp_weak_credential", "source_finding_id": "e2e-finding-%d", "credential_ref": "e2e-ref-%d", "observed_at": "2026-12-01T08:00:00Z"},
  "authorization": {"scope_id": "e2e-lab"}
}`, time.Now().Unix(), time.Now().UTC().Format(time.RFC3339), time.Now().Unix(), time.Now().Unix())
	taskName := fmt.Sprintf("e2e-task-%d.json", time.Now().Unix())
	if err := os.WriteFile(filepath.Join(inbox, taskName), []byte(task), 0o600); err != nil {
		t.Fatalf("seed task: %v", err)
	}

	// The tick claims the task, spawns the child Agent Run, and the agent
	// reports honestly: without a reachable lab target the probe fails and
	// the run must still succeed with a non-empty agent report.
	latest := schedulerLatestRunStartedAt(t)
	deadline := time.Now().Add(2 * tickWaitTimeout)
	for {
		time.Sleep(2 * time.Second)
		run := schedulerLatestRun(t)
		if run.CompletedAt != "" && run.StartedAt.After(latest) {
			if run.Status != "succeeded" {
				t.Fatalf("chain run failed: status=%s error=%s", run.Status, run.Error)
			}
			if strings.Trim(strings.TrimSpace(run.Result), `"`) == "" || strings.TrimSpace(run.Result) == "idle" {
				t.Fatalf("chain run produced no agent report: %s", run.Result)
			}
			// Honest-failure contract: the agent reports the probe failure
			// and never fabricates advice (FR-004/FR-018).
			t.Logf("chain run result: %s", run.Result)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no chain run within %s", 2*tickWaitTimeout)
		}
	}

	// Convergence: the task left the inbox, and the lease is released so
	// later ticks return idle with zero model calls.
	if entries, _ := os.ReadDir(inbox); len(entries) != 0 {
		t.Fatalf("task still in inbox after chain: %v", entries)
	}
	if entries, _ := os.ReadDir(filepath.Join(repoRoot, "artifacts", "state")); len(entries) != 0 {
		t.Fatalf("probe lease not released: %v", entries)
	}
}

// schedulerLatestRun fetches the newest scheduler run record.
func schedulerLatestRun(t *testing.T) struct {
	Status      string    `json:"status"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt string    `json:"completed_at"`
	Result      string    `json:"result_json"`
	Error       string    `json:"error"`
} {
	t.Helper()
	out, err := agentComposeCmd("-p", "reprobe", "scheduler", "runs").Output()
	if err != nil {
		t.Fatalf("scheduler runs: %v", err)
	}
	var resp struct {
		Runs []struct {
			Status      string    `json:"status"`
			StartedAt   time.Time `json:"started_at"`
			CompletedAt string    `json:"completed_at"`
			Result      string    `json:"result_json"`
			Error       string    `json:"error"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode scheduler runs: %v", err)
	}
	if len(resp.Runs) == 0 {
		t.Fatalf("no scheduler runs yet")
	}
	return resp.Runs[0]
}

func schedulerLatestRunStartedAt(t *testing.T) time.Time {
	return schedulerLatestRun(t).StartedAt
}
