// Package e2e hosts end-to-end tests that exercise real OctoBus deployments.
package e2e

// ---------------------------------------------------------------------------
// RTSP repro lab E2E (tasks.md T11): ten scenario classes against the
// deploy/lab docker lab, driving the REAL octobus/rtsp-evidence service
// layer (policy -> probe -> RTSP client) and evaluating the REAL Go
// evaluator (knowledge/rules.json) on its evidence bundles.
//
// Why a TS driver in a container: the lab bridge is `internal: true`
// (spec 10: no host exposure, no egress), so neither the host Go test nor a
// host node process can reach the lab targets. The driver (lab_driver.ts)
// is compiled with the repo's pinned typescript and executed by a throwaway
// container attached to the reprobe-lab_lab network, using a linux-arm64
// node runtime mounted from the host (REPROBE_LAB_NODE_BIN, default
// ~/sdk/node24-linux-arm64). Node v24 was chosen to match the pinned
// package.json engine; the runtime is a tarball from nodejs.org, verified
// independently of this test (it only needs to execute the driver).
//
// Scenario shapes without a lab service (Basic-only challenge, malformed
// challenge, malformed SDP, the RTSP-AUTH-006 synthetic boundary and the
// concurrency zero-request counter) are served by in-process fixture RTSP
// servers inside the driver, reached through docker network aliases: the
// client still dials a real 172.x address over the real bridge, so fixture
// counters observe real connections and real bytes — the observable
// substitute for packet capture prescribed by the task (see
// packet_assertions.sh for the network-level assertions).
//
// Environment:
//
//	deploy/lab/rebuild-mediamtx.sh                       # offline pinned image (idempotent)
//	docker compose -f deploy/lab/compose.yaml up -d --wait
//	go test ./tests/e2e -run TestLab -count=1
//
// Teardown:
//
//	docker compose -f deploy/lab/compose.yaml down
//
// The test SKIPS (with the exact unblock condition) when the lab, the
// linux node runtime or the host node/tsc toolchain is missing; it never
// fails on a missing environment.
// ---------------------------------------------------------------------------

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

const (
	labNetwork      = "reprobe-lab_lab"
	labRunnerImage  = "arm64v8/ubuntu:22.04"
	labDriverRel    = "tests/e2e/lab_driver.ts"
	labDistRel      = "tests/e2e/.lab-dist"
	labDriverJSRel  = "tests/e2e/.lab-dist/tests/e2e/lab_driver.js"
	labDriverRemote = "/repo/tests/e2e/.lab-dist/tests/e2e/lab_driver.js"

	// Fake, test-only credential values (spec 8.2; never production
	// credentials). They must never appear in the driver output.
	labWeakPassword  = "admin123"
	labFixedPassword = "replaced-weak-pw-2026"
)

var labFixtureAliases = []string{
	"rtsp-fixture-basic",
	"rtsp-fixture-malchallenge",
	"rtsp-fixture-malsdp",
	"rtsp-fixture-synthetic",
	"rtsp-fixture-counter",
}

// labEnv describes the lab E2E surface. All fields derive from environment
// variables or repo-relative defaults; nothing is invented.
type labEnv struct {
	repoRoot    string
	hostNode    string // host node binary (runs the repo-pinned tsc)
	tscPath     string
	driverTS    string
	driverJS    string
	distDir     string
	nodeRuntime string // linux-arm64 node binary, mounted into the runner
	nodeMount   string // directory containing nodeRuntime
	rulesPath   string
}

func loadLabEnv(t *testing.T) *labEnv {
	t.Helper()
	env := &labEnv{}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("lab: getwd: %v", err)
	}
	env.repoRoot = filepath.Clean(filepath.Join(cwd, "..", ".."))
	env.driverTS = filepath.Join(env.repoRoot, filepath.FromSlash(labDriverRel))
	env.distDir = filepath.Join(env.repoRoot, filepath.FromSlash(labDistRel))
	env.driverJS = filepath.Join(env.repoRoot, filepath.FromSlash(labDriverJSRel))
	env.tscPath = filepath.Join(env.repoRoot, "node_modules", "typescript", "bin", "tsc")
	env.rulesPath = filepath.Join(env.repoRoot, "knowledge", "rules.json")

	hostNode, err := exec.LookPath("node")
	if err == nil {
		env.hostNode = hostNode
	}

	runtime := os.Getenv("REPROBE_LAB_NODE_BIN")
	if runtime == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			runtime = filepath.Join(home, "sdk", "node24-linux-arm64", "bin", "node")
		}
	}
	env.nodeRuntime = runtime
	env.nodeMount = filepath.Dir(filepath.Dir(runtime))
	return env
}

// requireLabRuntime skips with the honest unblock condition when any part
// of the lab E2E environment is missing. Order mirrors the setup steps:
// docker, lab stack, linux node runtime, host node (for tsc), runner image.
func requireLabRuntime(t *testing.T, env *labEnv) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not on PATH; the RTSP lab E2E needs the docker CLI")
	}
	if !labStackRunning(env) {
		t.Skip("RTSP lab is not running; start it with: docker compose -f deploy/lab/compose.yaml up -d --wait")
	}
	if env.nodeRuntime == "" {
		t.Skip("linux-arm64 node runtime not found; set REPROBE_LAB_NODE_BIN or unpack node v24 linux-arm64 to ~/sdk/node24-linux-arm64 (see packet_assertions.sh for the exact download)")
	}
	if _, err := os.Stat(env.nodeRuntime); err != nil {
		t.Skipf("linux-arm64 node runtime missing at %s; set REPROBE_LAB_NODE_BIN or unpack node v24 linux-arm64 to ~/sdk/node24-linux-arm64", env.nodeRuntime)
	}
	if env.hostNode == "" {
		t.Skip("host node is not on PATH; it compiles the lab driver with the repo-pinned typescript")
	}
	if !imagePresent(labRunnerImage) {
		t.Skipf("runner image %s is not present locally; the lab E2E cannot execute the driver", labRunnerImage)
	}
}

func labStackRunning(env *labEnv) bool {
	out, err := exec.Command("docker", "network", "ls", "--format", "{{.Name}}").Output()
	if err != nil {
		return false
	}
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == labNetwork {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	for _, svc := range []string{"rtsp-weak", "rtsp-fixed", "rtsp-noauth", "rtsp-blackhole", "mtx-backend"} {
		out, err := exec.Command("docker", "inspect", "--format", "{{.State.Status}}", "reprobe-lab-"+svc+"-1").Output()
		if err != nil || strings.TrimSpace(string(out)) != "running" {
			return false
		}
	}
	return true
}

func imagePresent(image string) bool {
	out, err := exec.Command("docker", "images", "--format", "{{.Repository}}:{{.Tag}}").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == image {
			return true
		}
	}
	return false
}

// ensureDriverDist rebuilds the compiled driver when any of its sources is
// newer than the output (driver, service layer, generated protobuf code).
// The dist directory is gitignored (tests/e2e/.lab-dist/).
func ensureDriverDist(t *testing.T, env *labEnv) {
	t.Helper()
	stale := false
	jsInfo, err := os.Stat(env.driverJS)
	if err != nil {
		stale = true
	}
	if !stale {
		for _, dir := range []string{
			filepath.Join(env.repoRoot, "octobus", "rtsp-evidence", "src"),
			filepath.Join(env.repoRoot, "gen", "ts"),
		} {
			err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".ts") {
					return nil
				}
				info, err := entry.Info()
				if err == nil && info.ModTime().After(jsInfo.ModTime()) {
					stale = true
				}
				return nil
			})
			if err != nil {
				t.Fatalf("lab: scan sources %s: %v", dir, err)
			}
		}
	}
	if !stale {
		return
	}

	if err := os.MkdirAll(env.distDir, 0o755); err != nil {
		t.Fatalf("lab: create dist dir: %v", err)
	}
	args := []string{
		env.tscPath,
		"--outDir", env.distDir,
		"--module", "nodenext", "--moduleResolution", "nodenext",
		"--target", "es2023", "--lib", "es2023",
		"--types", "node", "--strict", "--skipLibCheck",
		env.driverTS,
	}
	cmd := exec.Command(env.hostNode, args...)
	cmd.Dir = env.repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("lab: tsc driver build failed: %v\n%s", err, out)
	}
}

// withoutProxy returns the process environment minus every proxy variable:
// the docker daemon's proxy is dead, and passing proxy settings to docker
// commands breaks them (see deploy/lab/README.md).
func withoutProxy(base []string) []string {
	var filtered []string
	for _, entry := range base {
		key := entry
		if sep := strings.Index(entry, "="); sep >= 0 {
			key = entry[:sep]
		}
		switch strings.ToLower(key) {
		case "http_proxy", "https_proxy", "all_proxy", "no_proxy":
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

// runDriver executes the compiled driver inside the lab network and returns
// its stdout (the JSON report) and stderr. A 120 s wall clock bounds the
// whole run (the driver itself is budgeted to ~10 s: two blackhole attempts
// at 3 s each plus fast handshakes).
func runDriver(t *testing.T, env *labEnv) ([]byte, []byte) {
	t.Helper()
	args := []string{"run", "--rm", "--network", labNetwork}
	for _, alias := range labFixtureAliases {
		args = append(args, "--network-alias", alias)
	}
	args = append(args,
		"-v", env.repoRoot+":/repo:ro",
		"-v", env.nodeMount+":/opt/node24:ro",
		"--entrypoint", "/opt/node24/bin/node",
		labRunnerImage, labDriverRemote,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = env.repoRoot
	cmd.Env = withoutProxy(os.Environ())
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("lab: driver run failed: %v\nstderr:\n%s", err, stderr.String())
	}
	return []byte(stdout.String()), []byte(stderr.String())
}

// ---------------------------------------------------------------------------
// Driver report types
// ---------------------------------------------------------------------------

type labDriverReport struct {
	Schema    string                   `json:"schema"`
	Scenarios []labScenarioResult      `json:"scenarios"`
	Fixtures  map[string]labFixtureObs `json:"fixtures"`
}

type labScenarioResult struct {
	ID              string          `json:"id"`
	RunID           string          `json:"runId"`
	ServiceError    *string         `json:"serviceError"`
	FailureReason   *string         `json:"failureReasonCode"`
	UnexpectedError *string         `json:"unexpectedError"`
	Outcome         *string         `json:"outcome"`
	ElapsedMs       float64         `json:"elapsedMs"`
	Evidence        json.RawMessage `json:"evidence"`
	Observations    labObservations `json:"observations"`
}

type labObservations struct {
	ResolveCount           int  `json:"resolveCount"`
	PolicyDialCount        int  `json:"policyDialCount"`
	ProbeConnectCount      int  `json:"probeConnectCount"`
	ProbeConnectHostsAreIP bool `json:"probeConnectHostsAreIp"`
	ProbeConnectAllPinned  bool `json:"probeConnectAllPinned"`
	EvidenceLogLines       int  `json:"evidenceLogLines"`
}

type labFixtureObs struct {
	Connections           int      `json:"connections"`
	Describes             int      `json:"describes"`
	AuthHeadersSeen       int      `json:"authHeadersSeen"`
	BasicHeaderSeen       bool     `json:"basicHeaderSeen"`
	RequestsPerConnection []int    `json:"requestsPerConnection"`
	AuthKinds             []string `json:"authKinds"`
}

// ---------------------------------------------------------------------------
// Scenario matrix
// ---------------------------------------------------------------------------

type labWant struct {
	id            string
	verdict       domain.Verdict
	reasonCode    string
	evidenceRefs  int // evaluator evidence_refs length
	attempts      int // bundle attempt count
	outcome       string
	serviceError  string // "" = no service error
	failureReason string // "" = no failure artifact reason
	resolve       int
	policyDial    int
	probeConnect  int
}

var labWants = []labWant{
	{id: "confirmed", verdict: domain.Confirmed, reasonCode: "HISTORICAL_ACCEPTED_CONTROL_REJECTED",
		evidenceRefs: 3, attempts: 3, outcome: "complete", resolve: 1, policyDial: 1, probeConnect: 3},
	{id: "fixed", verdict: domain.Fixed, reasonCode: "HISTORICAL_REJECTED_CONTROLS_REJECTED",
		evidenceRefs: 3, attempts: 3, outcome: "complete", resolve: 1, policyDial: 1, probeConnect: 3},
	{id: "noauth", verdict: domain.Unauthorized, reasonCode: "ANONYMOUS_ACCESS_ACCEPTED",
		evidenceRefs: 1, attempts: 1, outcome: "complete", resolve: 1, policyDial: 1, probeConnect: 1},
	{id: "derived-synthetic", verdict: domain.Inconclusive, reasonCode: "CREDENTIAL_INDEPENDENT_ACCEPTANCE",
		evidenceRefs: 3, attempts: 3, outcome: "complete", resolve: 1, policyDial: 1, probeConnect: 3},
	{id: "basic-only", verdict: domain.Inconclusive, reasonCode: "INSUFFICIENT_OR_INCOMPARABLE_EVIDENCE",
		evidenceRefs: 1, attempts: 1, outcome: "inconclusive", resolve: 1, policyDial: 1, probeConnect: 1},
	{id: "malformed-challenge", verdict: domain.Inconclusive, reasonCode: "INSUFFICIENT_OR_INCOMPARABLE_EVIDENCE",
		evidenceRefs: 1, attempts: 1, outcome: "inconclusive", resolve: 1, policyDial: 1, probeConnect: 1},
	{id: "malformed-sdp", verdict: domain.Inconclusive, reasonCode: "INSUFFICIENT_OR_INCOMPARABLE_EVIDENCE",
		evidenceRefs: 1, attempts: 1, outcome: "inconclusive", resolve: 1, policyDial: 1, probeConnect: 1},
	{id: "dns-denied", serviceError: "PERMISSION_DENIED", failureReason: "ADDRESS_DENIED",
		resolve: 1, policyDial: 0, probeConnect: 0},
	{id: "connection-refused", verdict: domain.Inconclusive, reasonCode: "INSUFFICIENT_OR_INCOMPARABLE_EVIDENCE",
		evidenceRefs: 1, attempts: 1, outcome: "inconclusive", resolve: 1, policyDial: 1, probeConnect: 1},
	{id: "blackhole", verdict: domain.Inconclusive, reasonCode: "INSUFFICIENT_OR_INCOMPARABLE_EVIDENCE",
		evidenceRefs: 1, attempts: 1, outcome: "inconclusive", resolve: 1, policyDial: 1, probeConnect: 1},
	{id: "concurrency-busy", verdict: domain.Inconclusive, reasonCode: "INSUFFICIENT_OR_INCOMPARABLE_EVIDENCE",
		evidenceRefs: 1, attempts: 1, outcome: "inconclusive", resolve: 1, policyDial: 1, probeConnect: 1},
	{id: "concurrency-refused", serviceError: "RESOURCE_EXHAUSTED",
		resolve: 0, policyDial: 0, probeConnect: 0},
}

func strPtr(s string) *string { return &s }

// scenarioByID finds a scenario result and fails the test when it is absent
// or carries an unexpected driver-side error.
func scenarioByID(t *testing.T, report *labDriverReport, id string) labScenarioResult {
	t.Helper()
	for _, sc := range report.Scenarios {
		if sc.ID == id {
			if sc.UnexpectedError != nil {
				t.Fatalf("lab: scenario %s: driver error: %s", id, *sc.UnexpectedError)
			}
			return sc
		}
	}
	t.Fatalf("lab: scenario %s missing from driver report", id)
	return labScenarioResult{}
}

// ---------------------------------------------------------------------------
// TestLabScenarios: the ten scenario classes, verdict/reason/evidence
// counts via the REAL evaluator, pinned-IP observations and zero-secret
// output.
// ---------------------------------------------------------------------------

func TestLabScenarios(t *testing.T) {
	env := loadLabEnv(t)
	requireLabRuntime(t, env)
	ensureDriverDist(t, env)
	stdout, stderr := runDriver(t, env)

	var report labDriverReport
	if err := json.Unmarshal(stdout, &report); err != nil {
		t.Fatalf("lab: driver report is not JSON: %v\nstdout:\n%s", err, stdout)
	}
	if report.Schema != "reprobe.lab.e2e.driver.v1" {
		t.Fatalf("lab: unexpected driver report schema %q", report.Schema)
	}

	rules, err := evaluator.LoadRuleSet(mustReadFile(t, env.rulesPath))
	if err != nil {
		t.Fatalf("lab: load knowledge rules: %v", err)
	}

	for _, want := range labWants {
		sc := scenarioByID(t, &report, want.id)
		t.Run(want.id, func(t *testing.T) {
			if want.serviceError == "" {
				if sc.ServiceError != nil {
					t.Fatalf("lab: %s: service error %q, want none", want.id, *sc.ServiceError)
				}
				if sc.FailureReason != nil {
					t.Fatalf("lab: %s: failure artifact reason %q, want none", want.id, *sc.FailureReason)
				}
			} else {
				if sc.ServiceError == nil || *sc.ServiceError != want.serviceError {
					t.Fatalf("lab: %s: service error = %v, want %s", want.id, sc.ServiceError, want.serviceError)
				}
			}
			if want.failureReason != "" {
				if sc.FailureReason == nil || *sc.FailureReason != want.failureReason {
					t.Fatalf("lab: %s: failure reason = %v, want %s", want.id, sc.FailureReason, want.failureReason)
				}
			}
			if want.outcome != "" {
				if sc.Outcome == nil || *sc.Outcome != want.outcome {
					t.Fatalf("lab: %s: probe outcome = %v, want %s", want.id, sc.Outcome, want.outcome)
				}
			}

			// Zero-secret invariants hold per scenario payload as well.
			assertNoSecrets(t, want.id, sc.Evidence)

			// Policy-level observability: exactly one DNS resolution, the
			// sanctioned policy dial, per-attempt fresh connections to the
			// pinned IP (never the hostname).
			if sc.Observations.ResolveCount != want.resolve {
				t.Fatalf("lab: %s: resolve count = %d, want %d (single resolution, pinned IP)",
					want.id, sc.Observations.ResolveCount, want.resolve)
			}
			if sc.Observations.PolicyDialCount != want.policyDial {
				t.Fatalf("lab: %s: policy dial count = %d, want %d",
					want.id, sc.Observations.PolicyDialCount, want.policyDial)
			}
			if sc.Observations.ProbeConnectCount != want.probeConnect {
				t.Fatalf("lab: %s: probe connect count = %d, want %d (one fresh connection per attempt)",
					want.id, sc.Observations.ProbeConnectCount, want.probeConnect)
			}
			if want.probeConnect > 0 {
				if !sc.Observations.ProbeConnectHostsAreIP {
					t.Fatalf("lab: %s: probe dialed a hostname; every attempt must dial the pinned IP literal", want.id)
				}
				if !sc.Observations.ProbeConnectAllPinned {
					t.Fatalf("lab: %s: probe dialed an address other than the pinned IP", want.id)
				}
			}

			if want.verdict == "" {
				// Denied/refused scenario: no evidence bundle may exist and
				// no evidence log line may be written.
				if len(sc.Evidence) != 0 && string(sc.Evidence) != "null" {
					t.Fatalf("lab: %s: denied request produced an evidence bundle: %s", want.id, sc.Evidence)
				}
				if sc.Observations.EvidenceLogLines != 0 {
					t.Fatalf("lab: %s: denied request wrote %d evidence log lines, want 0",
						want.id, sc.Observations.EvidenceLogLines)
				}
				return
			}

			// Evidence scenarios: parse with the real domain validator,
			// evaluate with the real knowledge rules and compare verdict,
			// reason code and evidence ref counts.
			bundle, err := domain.ParseEvidenceBundle(sc.Evidence, sc.RunID)
			if err != nil {
				t.Fatalf("lab: %s: evidence bundle invalid: %v\n%s", want.id, err, sc.Evidence)
			}
			if len(bundle.Attempts) != want.attempts {
				t.Fatalf("lab: %s: evidence attempts = %d, want %d", want.id, len(bundle.Attempts), want.attempts)
			}
			result, err := evaluator.Evaluate(rules, bundle)
			if err != nil {
				t.Fatalf("lab: %s: evaluate: %v", want.id, err)
			}
			if result.Verdict != want.verdict {
				t.Fatalf("lab: %s: verdict = %q, want %q", want.id, result.Verdict, want.verdict)
			}
			if result.ReasonCode != want.reasonCode {
				t.Fatalf("lab: %s: reason code = %q, want %q", want.id, result.ReasonCode, want.reasonCode)
			}
			if len(result.EvidenceRefs) != want.evidenceRefs {
				t.Fatalf("lab: %s: evidence refs = %d, want %d", want.id, len(result.EvidenceRefs), want.evidenceRefs)
			}
			if sc.Observations.EvidenceLogLines != 1 {
				t.Fatalf("lab: %s: evidence log lines = %d, want 1", want.id, sc.Observations.EvidenceLogLines)
			}
		})
	}

	// Attempt-shape spot checks that pin the exact evidence each fixture
	// must produce (beyond the evaluator verdict).
	assertAttempt := func(scenarioID string, attemptIdx int, check func(domain.Attempt) string) {
		t.Helper()
		sc := scenarioByID(t, &report, scenarioID)
		bundle, err := domain.ParseEvidenceBundle(sc.Evidence, sc.RunID)
		if err != nil {
			t.Fatalf("lab: %s: %v", scenarioID, err)
		}
		if attemptIdx >= len(bundle.Attempts) {
			t.Fatalf("lab: %s: attempt %d missing (have %d)", scenarioID, attemptIdx, len(bundle.Attempts))
		}
		if problem := check(bundle.Attempts[attemptIdx]); problem != "" {
			t.Fatalf("lab: %s: attempt %d: %s", scenarioID, attemptIdx, problem)
		}
	}
	opt := func(p any) string {
		if p == nil {
			return "<nil>"
		}
		v := reflect.ValueOf(p)
		if v.Kind() == reflect.Ptr {
			if v.IsNil() {
				return "<nil>"
			}
			return fmt.Sprint(v.Elem().Interface())
		}
		return fmt.Sprint(p)
	}

	// basic-only: unsupported_auth, Basic scheme, 401, zero Authorization.
	assertAttempt("basic-only", 0, func(a domain.Attempt) string {
		if a.Outcome != domain.UnsupportedAuth || a.AuthScheme == nil || *a.AuthScheme != domain.Basic ||
			a.RTSPStatus == nil || *a.RTSPStatus != 401 || a.ErrorClass == nil || *a.ErrorClass != domain.UnsupportedAuthScheme {
			return fmt.Sprintf("outcome=%s scheme=%s status=%s error=%s, want unsupported_auth/basic/401/unsupported_auth_scheme",
				a.Outcome, opt(a.AuthScheme), opt(a.RTSPStatus), opt(a.ErrorClass))
		}
		return ""
	})
	// malformed-challenge: protocol_error with malformed_rtsp class.
	assertAttempt("malformed-challenge", 0, func(a domain.Attempt) string {
		if a.Outcome != domain.ProtocolError || a.ErrorClass == nil || *a.ErrorClass != domain.MalformedRTSP {
			return fmt.Sprintf("outcome=%s error=%s, want protocol_error/malformed_rtsp", a.Outcome, opt(a.ErrorClass))
		}
		return ""
	})
	// malformed-sdp: 200 with sdp_valid=false -> protocol_error/invalid_sdp.
	assertAttempt("malformed-sdp", 0, func(a domain.Attempt) string {
		if a.Outcome != domain.ProtocolError || a.ErrorClass == nil || *a.ErrorClass != domain.InvalidSDP ||
			a.RTSPStatus == nil || *a.RTSPStatus != 200 || a.SDPValid == nil || *a.SDPValid {
			return fmt.Sprintf("outcome=%s error=%s status=%s sdp_valid=%s, want protocol_error/invalid_sdp/200/false",
				a.Outcome, opt(a.ErrorClass), opt(a.RTSPStatus), opt(a.SDPValid))
		}
		return ""
	})
	// connection-refused: connection_error with connection_refused class.
	assertAttempt("connection-refused", 0, func(a domain.Attempt) string {
		if a.Outcome != domain.ConnectionError || a.ErrorClass == nil || *a.ErrorClass != domain.ConnectionRefused {
			return fmt.Sprintf("outcome=%s error=%s, want connection_error/connection_refused", a.Outcome, opt(a.ErrorClass))
		}
		return ""
	})
	// blackhole: timeout with deadline_exceeded class.
	assertAttempt("blackhole", 0, func(a domain.Attempt) string {
		if a.Outcome != domain.Timeout || a.ErrorClass == nil || *a.ErrorClass != domain.DeadlineExceeded {
			return fmt.Sprintf("outcome=%s error=%s, want timeout/deadline_exceeded", a.Outcome, opt(a.ErrorClass))
		}
		return ""
	})

	// Fixture observability (the packet-capture substitute).
	fixtureWant := map[string]labFixtureObs{
		"basic":        {Connections: 1, Describes: 1, AuthHeadersSeen: 0, BasicHeaderSeen: false, RequestsPerConnection: []int{1}},
		"malchallenge": {Connections: 1, Describes: 1, AuthHeadersSeen: 0, BasicHeaderSeen: false, RequestsPerConnection: []int{1}},
		"malsdp":       {Connections: 1, Describes: 1, AuthHeadersSeen: 0, BasicHeaderSeen: false, RequestsPerConnection: []int{1}},
		"synthetic":    {Connections: 3, Describes: 5, AuthHeadersSeen: 2, BasicHeaderSeen: false, RequestsPerConnection: []int{1, 2, 2}, AuthKinds: []string{"historical", "other"}},
		"counter":      {Connections: 0, Describes: 0, AuthHeadersSeen: 0, BasicHeaderSeen: false, RequestsPerConnection: []int{}, AuthKinds: []string{}},
	}
	// nil and empty slices compare equal: the driver emits [] for unused
	// counters and json.Unmarshal may produce either.
	slicesEqual := func(a, b []int) bool {
		if len(a) == 0 && len(b) == 0 {
			return true
		}
		return reflect.DeepEqual(a, b)
	}
	stringsEqual := func(a, b []string) bool {
		if len(a) == 0 && len(b) == 0 {
			return true
		}
		return reflect.DeepEqual(a, b)
	}
	for name, want := range fixtureWant {
		got, ok := report.Fixtures[name]
		if !ok {
			t.Fatalf("lab: fixture %s missing from driver report", name)
		}
		if got.Connections != want.Connections || got.Describes != want.Describes ||
			got.AuthHeadersSeen != want.AuthHeadersSeen || got.BasicHeaderSeen != want.BasicHeaderSeen ||
			!slicesEqual(got.RequestsPerConnection, want.RequestsPerConnection) ||
			!stringsEqual(got.AuthKinds, want.AuthKinds) {
			t.Fatalf("lab: fixture %s observations = %+v, want %+v", name, got, want)
		}
	}

	// Zero-secret output: no credential values and no Authorization material
	// anywhere in the driver output.
	assertNoSecrets(t, "driver stdout", stdout)
	assertNoSecrets(t, "driver stderr", stderr)
}

// ---------------------------------------------------------------------------
// TestLabPacketAssertions: the packet-level assertion script passes against
// a live lab (equivalent observability via fixture counters, see the script
// header for the substitute rationale).
// ---------------------------------------------------------------------------

func TestLabPacketAssertions(t *testing.T) {
	env := loadLabEnv(t)
	requireLabRuntime(t, env)
	ensureDriverDist(t, env)

	script := filepath.Join(env.repoRoot, "tests", "e2e", "packet_assertions.sh")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("lab: packet_assertions.sh missing at %s: %v", script, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", script)
	cmd.Dir = env.repoRoot
	cmd.Env = withoutProxy(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("lab: packet_assertions.sh failed: %v\noutput:\n%s", err, out)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("lab: read %s: %v", path, err)
	}
	return raw
}

func assertNoSecrets(t *testing.T, name string, payload []byte) {
	t.Helper()
	text := string(payload)
	for _, secret := range []string{labWeakPassword, labFixedPassword} {
		if strings.Contains(text, secret) {
			t.Fatalf("lab: %s leaks credential value %q", name, secret)
		}
	}
	if strings.Contains(strings.ToLower(text), "authorization") {
		t.Fatalf("lab: %s leaks Authorization material", name)
	}
}
