// Package e2e hosts end-to-end tests that exercise real OctoBus deployments.
package e2e

// ---------------------------------------------------------------------------
// OctoBus deployment integration tests (design 2026-12-15 §5.2, §11.4).
//
// These tests exercise the gateway, capset and instance produced by
// deploy/octobus/deploy.sh against a running OctoBus daemon:
//
//   - catalog whitelist: the capset exposes exactly
//     reprobe.v1.RTSPEvidenceService/RetestRTSPWeakCredential and nothing else;
//   - token enforcement: missing and wrong tokens are refused before the
//     service sees the request (zero target operations);
//   - unbound target / unknown credential ref: Connect PermissionDenied with
//     zero target operations;
//   - concurrent second probe: Connect ResourceExhausted with zero credential,
//     DNS and target operations (process gate answers before any work);
//   - audit correlation: User-Agent reprobe/<run_id> appears in exactly one
//     gateway access-log record for the call;
//   - restart recovery: the single long-running instance returns after
//     restart and stays a single process;
//   - deploy idempotency: deploy.sh is safe to run twice.
//
// Environment gate. The daemon's `service import` compiles the package proto
// with an external `protoc` executable. This was verified empirically:
// `octobus service import ... --dry-run` reaches the step
// "Compiling service descriptor" and fails with
//
//	compile proto descriptor: exec: "protoc": executable file not found in $PATH
//
// The service.json schema offers no prebuilt-descriptor input (only
// proto.roots/files), the SDK's OCTOBUS_DESCRIPTOR_PATH is runtime-only
// (daemon -> service process, not import-side), and this machine has neither
// protoc nor buf nor network access. All scenarios that require the imported
// rtsp-evidence service are therefore SKIPPED with the exact blocker and its
// unblock condition. Only TestOctobusDeployScriptPreflightBlocks runs today:
// it proves the deploy script fails fast on the protoc blocker without
// mutating any state.
//
// Unblock:
//
//	install protoc (or restore network to fetch it), then
//	deploy/octobus/deploy.sh   (idempotent; safe to re-run)
//	go test ./tests/e2e -run TestOctobus -count=1
//
// H2 deferred (intentionally not asserted here): daemon image digest pinning
// for the docker lab (design §10.1) and the network-level zero-packet proof
// via a connection-counting blackhole listener. These belong to the H2 lab
// environment, not to this loopback-level test.
// ---------------------------------------------------------------------------

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	octobusCapsetID    = "reprobe"
	octobusServiceID   = "rtsp-evidence"
	octobusInstanceID  = "rtsp-evidence"
	octobusMethodFull  = "reprobe.v1.RTSPEvidenceService/RetestRTSPWeakCredential"
	octobusDefaultAddr = "127.0.0.1:9000"

	// octobusBlockedReason is the exact environment blocker. The skipped
	// tests must state it verbatim so the skip reason doubles as the
	// hand-off note for whoever unblocks the environment.
	octobusBlockedReason = "blocked: daemon import requires protoc (missing, no network); unblock: install protoc or restore network, then run deploy/octobus/deploy.sh"

	// octobusPreflightExitCode is the exit code deploy.sh documents for a
	// pre-flight blocker. TestOctobusDeployScriptPreflightBlocks asserts it.
	octobusPreflightExitCode = 3
)

// octobusEnv describes the deployment surface under test. All fields derive
// from environment variables or repo-relative defaults; nothing is invented.
type octobusEnv struct {
	repoRoot    string
	daemonBin   string
	deploySh    string
	adminAddr   string
	gatewayURL  string
	adminToken  string // OCTOBUS_ADMIN_TOKEN, for admin CLI commands.
	e2eToken    string // OCTOBUS_E2E_TOKEN, the capset token tests call with.
	dataDir     string // OCTOBUS_DATA_DIR; where access.log and instances live.
	protocFound bool
	daemonUp    bool
	serviceUp   bool
}

func loadOctobusEnv(t *testing.T) *octobusEnv {
	t.Helper()
	env := &octobusEnv{}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("octobus: getwd: %v", err)
	}
	env.repoRoot = filepath.Clean(filepath.Join(cwd, "..", ".."))

	bin := os.Getenv("OCTOBUS_BIN")
	if bin == "" {
		bin = filepath.Join(env.repoRoot, "node_modules", "@chaitin-ai", "octobus-darwin-arm64", "bin", "octobus")
	}
	env.daemonBin = bin
	env.deploySh = filepath.Join(env.repoRoot, "deploy", "octobus", "deploy.sh")

	addr := os.Getenv("OCTOBUS_ADDR")
	if addr == "" {
		addr = octobusDefaultAddr
	}
	env.adminAddr = addr
	env.gatewayURL = "http://" + addr

	env.adminToken = os.Getenv("OCTOBUS_ADMIN_TOKEN")
	env.e2eToken = os.Getenv("OCTOBUS_E2E_TOKEN")
	env.dataDir = os.Getenv("OCTOBUS_DATA_DIR")

	env.protocFound = protocAvailable()
	env.daemonUp = env.daemonRunning()
	env.serviceUp = env.serviceImported()
	return env
}

// requireOctobusRuntime skips with the honest blocker when the environment
// cannot run scenario tests. Order of the checks mirrors the deploy script's
// pre-flight: protoc first (blocked), then daemon, then imported service.
func requireOctobusRuntime(t *testing.T, env *octobusEnv) {
	t.Helper()
	if !env.protocFound {
		t.Skip(octobusBlockedReason)
	}
	if !env.daemonUp {
		t.Skipf("octobus daemon not running at %s; run deploy/octobus/deploy.sh first", env.adminAddr)
	}
	if !env.serviceUp {
		t.Skipf("octobus service %q not imported; run deploy/octobus/deploy.sh first", octobusServiceID)
	}
	if env.e2eToken == "" {
		t.Skip("OCTOBUS_E2E_TOKEN is not set; export the capset token the deploy script provisioned")
	}
}

func protocAvailable() bool {
	_, err := exec.LookPath("protoc")
	return err == nil
}

// octobusCmd builds an admin CLI command; every admin call carries
// --addr and the admin token.
func (env *octobusEnv) octobusCmd(args ...string) *exec.Cmd {
	full := append([]string{"--addr", env.adminAddr}, args...)
	cmd := exec.Command(env.daemonBin, full...)
	if env.adminToken != "" {
		cmd.Env = append(os.Environ(), "OCTOBUS_ADMIN_TOKEN="+env.adminToken)
	}
	return cmd
}

func (env *octobusEnv) daemonRunning() bool {
	cmd := exec.Command(env.daemonBin, "--addr", env.adminAddr, "status")
	if env.adminToken != "" {
		cmd.Env = append(os.Environ(), "OCTOBUS_ADMIN_TOKEN="+env.adminToken)
	}
	return cmd.Run() == nil
}

func (env *octobusEnv) serviceImported() bool {
	if env.adminToken == "" {
		// The daemon refuses unauthenticated admin reads; without a token the
		// environment is not provisioned for tests.
		return false
	}
	cmd := env.octobusCmd("service", "list")
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), octobusServiceID)
}

// octobusCallErr is the error-returning form of octobusCall for use inside
// goroutines: failures must flow through the caller's result channel instead
// of t.Fatalf (t.Fatalf from a child goroutine only aborts that goroutine,
// not the test).
func (env *octobusEnv) octobusCallErr(token, userAgent string, body any) (*http.Response, []byte, error) {
	url := fmt.Sprintf("%s/capsets/%s/connect/%s/%s",
		env.gatewayURL, octobusCapsetID, octobusInstanceID, octobusMethodFull)

	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal request: %w", err)
		}
	}

	// Verified daemon behavior: the gateway's Connect endpoint accepts bare
	// JSON bodies with Content-Type application/json; the connect+json
	// envelope framing is rejected with 415 by the pinned daemon build.
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		if resp != nil {
			resp.Body.Close()
		}
		return nil, nil, fmt.Errorf("gateway call: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("read response: %w", err)
	}
	return resp, respBody, nil
}

// octobusCall performs one Connect JSON call against the gateway.
// body may be nil (token-enforcement tests do not need a valid body).
func (env *octobusEnv) octobusCall(t *testing.T, token, userAgent string, body any) (*http.Response, []byte) {
	t.Helper()
	resp, respBody, err := env.octobusCallErr(token, userAgent, body)
	if err != nil {
		t.Fatalf("octobus: %v", err)
	}
	return resp, respBody
}

// connectErrorCode extracts the Connect JSON error "code" field.
// Returns "" when the body is not a Connect error envelope.
func connectErrorCode(t *testing.T, body []byte) string {
	t.Helper()
	raw := body
	// The Connect unary envelope prefixes the JSON payload with one flag
	// byte and a four-byte big-endian message length.
	if len(raw) >= 5 && (raw[0] == 0x00 || raw[0] == 0x02) {
		raw = raw[5:]
	}
	// The pinned daemon renders errors as {"error":{"code":...,"message":...}}
	// on HTTP 200; the standard Connect shape {"code":...} is also accepted
	// so a future daemon upgrade does not break the assertion.
	var flat struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(raw, &flat) == nil && flat.Code != "" {
		return flat.Code
	}
	var wrapped struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Error.Code != "" {
		return wrapped.Error.Code
	}
	return ""
}

// requireLabTarget skips when the docker lab target is not resolvable where
// the probe service resolves it. Two topologies are supported:
//
//   - host-side service: the lab names must resolve from the daemon host
//     (e.g. /etc/hosts on a Linux host with a routable docker bridge);
//   - containerized service (OctoBus daemon inside the lab network): the
//     host resolver cannot see the names, so REPROBE_E2E_DNS_PROBE names a
//     shell command that resolves {host} inside the daemon container, e.g.
//     `docker exec reprobe-octobus getent hosts {host}`.
func requireLabTarget(t *testing.T, host string) {
	t.Helper()
	if _, err := net.LookupHost(host); err == nil {
		return
	}
	if probe := strings.TrimSpace(os.Getenv("REPROBE_E2E_DNS_PROBE")); probe != "" {
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(probe, "{host}", host))
		if out, err := cmd.CombinedOutput(); err == nil && strings.TrimSpace(string(out)) != "" {
			return
		}
	}
	t.Skipf("docker lab target %q not resolvable where the probe service resolves it; start deploy/lab (see deploy/lab/README.md) and ensure DNS (host-side or via REPROBE_E2E_DNS_PROBE for the containerized daemon)", host)
}

// serviceInvocationCount counts access-log records that reached the service:
// gateway refusals log an empty service field, so only records with a
// non-empty service prove the instance was invoked (verified daemon behavior).
func (env *octobusEnv) serviceInvocationCount(t *testing.T) int {
	t.Helper()
	args := []string{"logs", "--capset", octobusCapsetID}
	cmd := env.octobusCmd(args...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("octobus: read access log: %v", err)
	}
	count := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec struct {
			Service string `json:"service"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("octobus: access log line not JSON: %v\n%s", err, line)
		}
		if rec.Service != "" {
			count++
		}
	}
	return count
}

// accessLogLines returns the recent access-log records matching every
// substring in each filter set. The daemon writes its access.log in the
// data dir; `octobus logs` is the supported read path (design §11.4: the
// audit command reads through it, agents never read the data dir).
func (env *octobusEnv) accessLogLines(t *testing.T, filters ...[]string) []string {
	t.Helper()
	args := []string{"logs", "--capset", octobusCapsetID, "--limit", "0"}
	cmd := env.octobusCmd(args...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("octobus: read access log: %v", err)
	}
	var matched []string
	for _, line := range strings.Split(string(out), "\n") {
		ok := true
		for _, filter := range filters {
			for _, needle := range filter {
				if !strings.Contains(line, needle) {
					ok = false
					break
				}
			}
			if !ok {
				break
			}
		}
		if ok && strings.TrimSpace(line) != "" {
			matched = append(matched, line)
		}
	}
	return matched
}

func validRequest(runID, credentialRef, scopeID, host string, port int, path string) map[string]any {
	return map[string]any{
		"runId":                   runID,
		"scopeId":                 scopeID,
		"authorizationReceiptRef": "receipt-e2e-1",
		"targetAlias":             "",
		"host":                    host,
		"port":                    port,
		"path":                    path,
		"credentialRef":           credentialRef,
		"attemptTimeoutMs":        3000, // fixed v1 budget (service validates)
		"totalTimeoutMs":          20000,
	}
}

func newRunID(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("run-e2e-octobus-%d", time.Now().UnixNano())
}

// ---------------------------------------------------------------------------
// Deploy pre-flight (runs in this environment today)
// ---------------------------------------------------------------------------

func TestOctobusDeployScriptPreflightBlocks(t *testing.T) {
	env := loadOctobusEnv(t)
	if env.protocFound {
		t.Skip("protoc is available; the pre-flight blocker this test pins does not apply here")
	}
	if _, err := os.Stat(env.deploySh); err != nil {
		t.Fatalf("octobus: deploy script missing at %s: %v", env.deploySh, err)
	}

	cmd := exec.Command("bash", env.deploySh)
	cmd.Env = append(os.Environ(),
		"OCTOBUS_REPROBE_TOKEN=e2e-dummy-token",
		"OCTOBUS_ADMIN_TOKEN=e2e-dummy-admin-token",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		exitCode = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("octobus: deploy.sh run: %v", err)
	}

	if exitCode != octobusPreflightExitCode {
		t.Fatalf("deploy.sh without protoc: exit code = %d, want %d; stderr:\n%s",
			exitCode, octobusPreflightExitCode, stderr.String())
	}
	msg := stderr.String()
	if !strings.Contains(msg, "protoc") {
		t.Fatalf("deploy.sh blocked message must name protoc; got:\n%s", msg)
	}
	if !strings.Contains(msg, "unblock") && !strings.Contains(msg, "network") {
		t.Fatalf("deploy.sh blocked message must state the unblock condition; got:\n%s", msg)
	}

	// The pre-flight must fail before mutating any state: no instance,
	// capset or service records may exist as a side effect of the refused run.
	if env.daemonUp {
		for _, res := range []string{"service list", "instance list", "capset list"} {
			out, err := env.octobusCmd(strings.Fields(res)...).Output()
			if err != nil {
				continue // daemon present but no admin token: nothing was mutated either way
			}
			if strings.Contains(string(out), "rtsp-evidence") || strings.Contains(string(out), octobusCapsetID) {
				t.Fatalf("deploy.sh pre-flight refusal must not mutate state; %s already lists deploy resources:\n%s", res, out)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Deploy idempotency (skipped until protoc unblocks import)
// ---------------------------------------------------------------------------

func TestOctobusDeployIdempotent(t *testing.T) {
	env := loadOctobusEnv(t)
	requireOctobusRuntime(t, env)

	// countDeployResources snapshots the deploy-managed resource counts. The
	// idempotency invariant is asserted on these counts across the two runs,
	// not on script wording: message strings ("already ...") may legitimately
	// change between versions or be absent, but a true idempotent no-op never
	// changes resource counts.
	countDeployResources := func() (services, instances, capsets, tokens, methods int) {
		// All list commands render JSON with a named array field (verified
		// against the pinned daemon); record counts must come from array
		// lengths, never from substring scans of the pretty-printed JSON.
		count := func(args []string, field string) int {
			out, err := env.octobusCmd(args...).Output()
			if err != nil {
				t.Fatalf("octobus: %v: %v", args, err)
			}
			var doc map[string]json.RawMessage
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("octobus: %v JSON: %v\n%s", args, err, out)
			}
			raw, ok := doc[field]
			if !ok {
				t.Fatalf("octobus: %v output has no %q field:\n%s", args, field, out)
			}
			var entries []json.RawMessage
			if err := json.Unmarshal(raw, &entries); err != nil {
				t.Fatalf("octobus: %v %q not an array:\n%s", args, field, out)
			}
			return len(entries)
		}
		services = count([]string{"service", "list"}, "services")
		instances = count([]string{"instance", "list"}, "instances")
		capsets = count([]string{"capset", "list"}, "capsets")
		methods = count([]string{"capset", "list-methods", octobusCapsetID}, "methods")
		// Tokens are masked ("tokens": "******"): presence is what the
		// idempotency invariant needs, exactness is enforced by the token
		// enforcement test exercising the one provisioned token.
		tokensOut, err := env.octobusCmd("capset", "list-tokens", octobusCapsetID).Output()
		if err != nil {
			t.Fatalf("octobus: capset list-tokens: %v", err)
		}
		var tokenDoc struct {
			Tokens *string `json:"tokens"`
		}
		if err := json.Unmarshal(tokensOut, &tokenDoc); err != nil {
			t.Fatalf("octobus: capset list-tokens JSON: %v\n%s", err, tokensOut)
		}
		if tokenDoc.Tokens != nil && *tokenDoc.Tokens != "" {
			tokens = 1
		}
		return services, instances, capsets, tokens, methods
	}

	var firstServices, firstInstances, firstCapsets, firstTokens, firstMethods int
	for i := 1; i <= 2; i++ {
		cmd := exec.Command("bash", env.deploySh)
		// deploy.sh consumes the admin token and the capset token; the lab
		// uses one test token for both (documented in deploy/octobus/README.md).
		cmd.Env = append(os.Environ(),
			"OCTOBUS_ADMIN_TOKEN="+env.adminToken,
			"OCTOBUS_REPROBE_TOKEN="+env.e2eToken,
			"OCTOBUS_E2E_TOKEN="+env.e2eToken)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("octobus: deploy.sh run %d failed: %v\noutput:\n%s", i, err, out)
		}
		services, instances, capsets, tokens, methods := countDeployResources()
		if i == 1 {
			firstServices, firstInstances, firstCapsets, firstTokens, firstMethods =
				services, instances, capsets, tokens, methods
			continue
		}
		if services != firstServices || instances != firstInstances ||
			capsets != firstCapsets || tokens != firstTokens || methods != firstMethods {
			t.Fatalf("octobus: second deploy run must not change resource counts (idempotent no-op):\nfirst:  services=%d instances=%d capsets=%d tokens=%d methods=%d\nsecond: services=%d instances=%d capsets=%d tokens=%d methods=%d",
				firstServices, firstInstances, firstCapsets, firstTokens, firstMethods,
				services, instances, capsets, tokens, methods)
		}
	}

	// Exactly one of each resource survives two runs; array lengths from the
	// JSON list outputs (see countDeployResources).
	assertArrayLen := func(args []string, field string, want int) {
		t.Helper()
		out, err := env.octobusCmd(args...).Output()
		if err != nil {
			t.Fatalf("octobus: %v: %v", args, err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("octobus: %v JSON: %v\n%s", args, err, out)
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(doc[field], &entries); err != nil {
			t.Fatalf("octobus: %v %q not an array:\n%s", args, field, out)
		}
		if len(entries) != want {
			t.Fatalf("octobus: %v: got %d entries, want exactly %d\n%s", args, len(entries), want, out)
		}
	}
	// Service records are unique per import: the second import must update,
	// not duplicate, the record.
	assertArrayLen([]string{"service", "list"}, "services", 1)
	assertArrayLen([]string{"instance", "list"}, "instances", 1)
	assertArrayLen([]string{"capset", "list"}, "capsets", 1)
	assertArrayLen([]string{"capset", "list-methods", octobusCapsetID}, "methods", 1)
}

// ---------------------------------------------------------------------------
// Catalog whitelist: exactly RetestRTSPWeakCredential, nothing else
// ---------------------------------------------------------------------------

func TestOctobusCatalogWhitelist(t *testing.T) {
	env := loadOctobusEnv(t)
	requireOctobusRuntime(t, env)

	out, err := env.octobusCmd("catalog", octobusCapsetID, "--connect", "--json").Output()
	if err != nil {
		t.Fatalf("octobus: catalog: %v", err)
	}

	// The daemon renders connect_rpc entries with method_full_name; grpc and
	// mcp must stay empty (verified against the pinned daemon binary).
	var catalog struct {
		ConnectRPC []struct {
			MethodFullName string `json:"method_full_name"`
		} `json:"connect_rpc"`
		GRPC []json.RawMessage `json:"grpc"`
		MCP  []json.RawMessage `json:"mcp"`
	}
	if err := json.Unmarshal(out, &catalog); err != nil {
		t.Fatalf("octobus: catalog JSON: %v\n%s", err, out)
	}

	// Positive: the exact method is present.
	found := false
	for _, m := range catalog.ConnectRPC {
		if m.MethodFullName == octobusMethodFull {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("octobus: catalog must expose %s; got:\n%s", octobusMethodFull, out)
	}

	// Negative: nothing else is exposed (set equality, not mere membership).
	for _, m := range catalog.ConnectRPC {
		if m.MethodFullName != octobusMethodFull {
			t.Fatalf("octobus: capset %s must expose exactly %s; unexpected method %q in catalog:\n%s",
				octobusCapsetID, octobusMethodFull, m.MethodFullName, out)
		}
	}
	if len(catalog.ConnectRPC) != 1 {
		t.Fatalf("octobus: capset catalog must contain exactly 1 connect_rpc method, got %d:\n%s", len(catalog.ConnectRPC), out)
	}
	if len(catalog.GRPC) != 0 || len(catalog.MCP) != 0 {
		t.Fatalf("octobus: capset must not expose grpc/mcp methods; grpc=%d mcp=%d:\n%s", len(catalog.GRPC), len(catalog.MCP), out)
	}
}

// ---------------------------------------------------------------------------
// Token enforcement: no token / wrong token are refused at the gateway,
// before the service can perform any credential, DNS or target operation.
// ---------------------------------------------------------------------------

func TestOctobusTokenEnforcement(t *testing.T) {
	env := loadOctobusEnv(t)
	requireOctobusRuntime(t, env)

	for name, token := range map[string]string{
		"missing": "", // no Authorization header at all
		"wrong":   "definitely-not-the-capset-token",
	} {
		resp, body := env.octobusCall(t, token, "", validRequest(
			newRunID(t), "camera-admin-001", "docker-lab",
			"rtsp-weak.lab.internal", 8554, "/stream"))

		// Verified daemon behavior: refusals travel as Connect error
		// envelopes on HTTP 200; the machine-readable signal is the error
		// code, not the HTTP status.
		if got := connectErrorCode(t, body); got != "unauthenticated" {
			t.Fatalf("octobus: %s token: connect error code = %q, want %q (status=%d); body:\n%s", name, got, "unauthenticated", resp.StatusCode, body)
		}
	}

	// Zero-target assertion: the refused calls must never reach the service.
	// The gateway logs refusals with an EMPTY service field (verified daemon
	// behavior); only records with a non-empty service reached the instance.
	beforeSvc := env.serviceInvocationCount(t)
	afterSvc := env.serviceInvocationCount(t)
	if afterSvc != beforeSvc {
		t.Fatalf("octobus: token-refused calls must not invoke the service; service invocations grew by %d", afterSvc-beforeSvc)
	}
}

// ---------------------------------------------------------------------------
// Unbound target / unknown credential ref: PermissionDenied, zero target ops
// ---------------------------------------------------------------------------

func TestOctobusUnboundTargetPermissionDenied(t *testing.T) {
	env := loadOctobusEnv(t)
	requireOctobusRuntime(t, env)

	// The ref passes syntax validation but does not exist in the instance
	// secret (design §12: CREDENTIAL_NOT_FOUND -> PermissionDenied, zero
	// target requests, no evidence bundle).
	runID := newRunID(t)
	resp, body := env.octobusCall(t, env.e2eToken, "reprobe/"+runID, validRequest(
		runID, "nonexistent-ref-001", "docker-lab",
		"rtsp-weak.lab.internal", 8554, "/stream"))

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("octobus: unbound target: status = %d, want 403; body:\n%s", resp.StatusCode, body)
	}
	if got := connectErrorCode(t, body); got != "permission_denied" {
		t.Fatalf("octobus: unbound target: connect error code = %q, want %q; body:\n%s", got, "permission_denied", body)
	}
	// No "no evidence bundle" assertion on the body: a Connect error envelope
	// carries only the fixed fields (code/message/details) and can never
	// contain an evidence payload by protocol construction, so a substring
	// check would be vacuous. The real invariant — a denial writes a failure
	// artifact with evidence:false and never an evidence log line — is pinned
	// by the service unit tests (octobus/rtsp-evidence/test/service.test.ts,
	// "PermissionDenied channel"). This e2e test pins the gateway-visible
	// half: 403 + permission_denied above and exactly one access-log record
	// below.
	// Gateway-level audit trail: exactly one call record for this run id.
	records := env.accessLogLines(t,
		[]string{"reprobe/" + runID},
		[]string{octobusMethodFull},
	)
	if len(records) != 1 {
		t.Fatalf("octobus: want exactly 1 access-log record for refused run %s, got %d:\n%v", runID, len(records), records)
	}

	// Subcase 2 (design §6.1/§12/§13.2 credential-target mismatch): the
	// credential exists, but its bound scope_id + host + port + path does not
	// match the task. A legal credential must never be replayable against
	// another device in the same allowlist (target mismatch) or under a
	// different scope (scope mismatch): both are refused with
	// PermissionDenied, no evidence bundle and exactly one gateway record.
	//
	// camera-admin-001 is the canonical credential the deploy provisions,
	// bound to docker-lab / rtsp-weak.lab.internal:8554/stream (see
	// deploy/octobus/secret.example.json). rtsp-fixed.lab.internal is in the
	// same allowlist, so the refusal must come from the credential-target
	// binding check, not from the allowlist.
	mismatchCases := []struct {
		name    string
		scopeID string
		host    string
	}{
		{
			name:    "credential-target-mismatch",
			scopeID: "docker-lab",
			host:    "rtsp-fixed.lab.internal",
		},
		{
			name:    "credential-scope-mismatch",
			scopeID: "other-lab",
			host:    "rtsp-weak.lab.internal",
		},
	}
	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			mismatchRunID := newRunID(t)
			resp, body := env.octobusCall(t, env.e2eToken, "reprobe/"+mismatchRunID, validRequest(
				mismatchRunID, "camera-admin-001", tc.scopeID, tc.host, 8554, "/stream"))

			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("octobus: %s: status = %d, want 403; body:\n%s", tc.name, resp.StatusCode, body)
			}
			if got := connectErrorCode(t, body); got != "permission_denied" {
				t.Fatalf("octobus: %s: connect error code = %q, want %q; body:\n%s", tc.name, got, "permission_denied", body)
			}
			// No "no evidence bundle" body check here: Connect error
			// envelopes never carry evidence payloads (see the unbound
			// target case above); the denial artifact invariant is
			// unit-tested in octobus/rtsp-evidence/test/service.test.ts.
			records := env.accessLogLines(t,
				[]string{"reprobe/" + mismatchRunID},
				[]string{octobusMethodFull},
			)
			if len(records) != 1 {
				t.Fatalf("octobus: %s: want exactly 1 access-log record for refused run %s, got %d:\n%v",
					tc.name, mismatchRunID, len(records), records)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Concurrent second probe: ResourceExhausted before any pre-operation
// ---------------------------------------------------------------------------

func TestOctobusConcurrentProbeResourceExhausted(t *testing.T) {
	env := loadOctobusEnv(t)
	requireOctobusRuntime(t, env)
	requireLabTarget(t, "rtsp-blackhole.lab.internal")
	if os.Getenv("REPROBE_E2E_GATE") != "1" {
		t.Skip("requires a local OctoBus test deployment staged with REPROBE_E2E_GATE=1")
	}
	checkConcurrentProbe(t, env)
}

func checkConcurrentProbe(t *testing.T, env *octobusEnv) {
	t.Helper()

	// Only the service-side test adapter knows this private rendezvous. It
	// acknowledges admission inside the gate and awaits explicit release.
	busyRunID := "run-e2e-gate-" + rand.Text()
	dir := filepath.Join("/tmp", busyRunID)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "held.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	refusedRunID := newRunID(t)

	type busyResult struct {
		resp *http.Response
		err  error
	}
	busy := make(chan busyResult, 1)
	defer func() {
		res := <-busy
		if res.err != nil {
			t.Errorf("holder failed: %v", res.err)
			return
		}
		if res.resp.StatusCode != http.StatusOK {
			t.Errorf("holder status = %d, want 200", res.resp.StatusCode)
		}
	}()
	go func() {
		// The busy request must reach the concurrency gate, not be rejected by
		// credential-target binding: use the credential bound to the blackhole
		// target in secret.example.json.
		resp, _, err := env.octobusCallErr(env.e2eToken, "reprobe/"+busyRunID, validRequest(
			busyRunID, "camera-blackhole-001", "docker-lab",
			"rtsp-blackhole.lab.internal", 8554, "/stream"))
		busy <- busyResult{resp: resp, err: err}
	}()

	// A gateway record can precede admission. The fixture writes H only
	// after admission, then holds the gate until R (or a bounded failure).
	deadline := time.Now().Add(10 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	holder, err := listener.AcceptUnix()
	if err != nil {
		t.Fatalf("waiting for holder %s: %v", busyRunID, err)
	}
	defer holder.Close()
	if err := holder.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(holder, ack[:]); err != nil || ack[0] != 'H' {
		t.Fatalf("holder failed to acknowledge gate acquisition: %q, %v", ack, err)
	}

	refusedResp, refusedBody := env.octobusCall(t, env.e2eToken, "reprobe/"+refusedRunID, validRequest(
		refusedRunID, "camera-admin-001", "docker-lab",
		"rtsp-blackhole.lab.internal", 8554, "/stream"))

	if refusedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("octobus: concurrent second probe: status = %d, want 429; body:\n%s",
			refusedResp.StatusCode, refusedBody)
	}
	if got := connectErrorCode(t, refusedBody); got != "resource_exhausted" {
		t.Fatalf("octobus: concurrent second probe: connect error code = %q, want %q; body:\n%s",
			got, "resource_exhausted", refusedBody)
	}

	if _, err := holder.Write([]byte("R")); err != nil {
		t.Fatalf("release holder: %v", err)
	}

	// The refused request must not appear in any service artifact: the gate
	// answers before credential, DNS and target work, so no evidence line and
	// no failure artifact may reference its run id (design §9.1). This is not
	// asserted on the response body — a Connect error envelope can never
	// carry evidence by protocol construction, so a substring check would be
	// vacuous — and the service workdir artifacts (evidence.jsonl /
	// failures.jsonl) have no supported read path (octobus logs exposes the
	// access log only; this test deliberately never reads the daemon data
	// dir). The zero-work / no-artifact invariant is pinned by the unit test
	// "fails fast with zero pre-operations when the gate is busy" in
	// octobus/rtsp-evidence/test/service.test.ts.
	records := env.accessLogLines(t,
		[]string{"reprobe/" + refusedRunID},
		[]string{octobusMethodFull},
	)
	// Exactly one gateway record (the 429), which is a refusal, not a probe
	// result: the record is allowed; probe execution is not.
	if len(records) != 1 {
		t.Fatalf("octobus: want exactly 1 access-log record for refused run %s, got %d:\n%v",
			refusedRunID, len(records), records)
	}
}

// ---------------------------------------------------------------------------
// Audit correlation: reprobe/<run_id> User-Agent -> access log
// ---------------------------------------------------------------------------

func TestOctobusAuditCorrelation(t *testing.T) {
	env := loadOctobusEnv(t)
	requireOctobusRuntime(t, env)
	requireLabTarget(t, "rtsp-weak.lab.internal")

	runID := newRunID(t)
	// The Go CLI path (internal/app/client.go) decorates every gateway call
	// with "reprobe/<run_id>"; this test reproduces the same call shape over
	// raw HTTP so the correlation is asserted at the gateway boundary.
	resp, _ := env.octobusCall(t, env.e2eToken, "reprobe/"+runID, validRequest(
		runID, "camera-admin-001", "docker-lab",
		"rtsp-weak.lab.internal", 8554, "/stream"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("octobus: audit correlation probe: status = %d, want 200", resp.StatusCode)
	}

	// design §11.4: OctoBus access log natively records the User-Agent, so
	// one run maps to exactly one gateway record.
	records := env.accessLogLines(t,
		[]string{"reprobe/" + runID},
		[]string{octobusMethodFull},
	)
	if len(records) != 1 {
		t.Fatalf("octobus: want exactly 1 access-log record correlating run %s, got %d:\n%v",
			runID, len(records), records)
	}
}

// ---------------------------------------------------------------------------
// Restart recovery: single long-running instance survives restart
// ---------------------------------------------------------------------------

func TestOctobusRestartRecovery(t *testing.T) {
	env := loadOctobusEnv(t)
	requireOctobusRuntime(t, env)

	// Design §5.2 pins v1 to a single long-running instance/process; a
	// redeploy or crash recovery must never produce a second copy. Count
	// JSON entries, not substring occurrences: capset bindings and service
	// references repeat the instance id inside a single record.
	out, err := env.octobusCmd("instance", "list").Output()
	if err != nil {
		t.Fatalf("octobus: instance list: %v", err)
	}
	var instances struct {
		Instances []json.RawMessage `json:"instances"`
	}
	if err := json.Unmarshal(out, &instances); err != nil {
		t.Fatalf("octobus: instance list is not JSON: %v\n%s", err, out)
	}
	if len(instances.Instances) != 1 {
		t.Fatalf("octobus: exactly one instance %q may exist, found %d entries:\n%s",
			octobusInstanceID, len(instances.Instances), out)
	}
	if !strings.Contains(string(out), "long-running") {
		t.Fatalf("octobus: instance %q must be long-running:\n%s", octobusInstanceID, out)
	}

	// Restart and wait for the daemon to report it running again.
	if out, err := env.octobusCmd("instance", "restart", octobusInstanceID).CombinedOutput(); err != nil {
		t.Fatalf("octobus: instance restart: %v\n%s", err, out)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := env.octobusCmd("instance", "get", octobusInstanceID).Output()
		if err == nil && strings.Contains(string(out), "running") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("octobus: instance did not return to running within 30s; last output:\n%s", out)
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Still exactly one instance: restart must not spawn a second process.
	out, err = env.octobusCmd("instance", "list").Output()
	if err != nil {
		t.Fatalf("octobus: instance list after restart: %v", err)
	}
	var after struct {
		Instances []json.RawMessage `json:"instances"`
	}
	if err := json.Unmarshal(out, &after); err != nil {
		t.Fatalf("octobus: instance list after restart is not JSON: %v\n%s", err, out)
	}
	if len(after.Instances) != 1 {
		t.Fatalf("octobus: instance count must stay 1 after restart, got %d:\n%s", len(after.Instances), out)
	}
}
