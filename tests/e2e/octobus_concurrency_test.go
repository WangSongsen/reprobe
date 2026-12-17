package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The gateway logs the holder before the service acquires the gate. Only
// the service-side rendezvous can establish overlap with the second call.
func TestConcurrentProbeIgnoresEarlyGatewayRecord(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	daemon := filepath.Join(dir, "octobus")
	t.Setenv("TEST_GATEWAY_LOG", logPath)
	t.Setenv("TEST_EARLY_READ", filepath.Join(dir, "early-read"))
	const logReader = `#!/bin/sh
[ "$(wc -l < "$TEST_GATEWAY_LOG")" -ge 2 ] || touch "$TEST_EARLY_READ"
cat "$TEST_GATEWAY_LOG"
`
	if err := os.WriteFile(daemon, []byte(logReader), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	contender := make(chan struct{})
	var held atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runID := strings.TrimPrefix(r.UserAgent(), "reprobe/")
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Error(err)
			return
		}
		fmt.Fprintln(f, r.UserAgent(), octobusMethodFull)
		f.Close()
		var request struct {
			RunID         string
			CredentialRef string
			Host          string
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		if request.RunID != runID || request.Host != "rtsp-blackhole.lab.internal" {
			t.Errorf("unexpected run ID or target")
			return
		}
		if request.CredentialRef == "camera-blackhole-001" {
			if _, err := os.Stat(filepath.Join("/tmp", runID, "held.sock")); os.IsNotExist(err) {
				// Early gateway visibility alone cannot admit the holder.
				select {
				case <-contender:
				case <-time.After(5 * time.Second):
				}
				return
			}
			held.Store(true)
			defer held.Store(false)
			// Exercise the same Node rendezvous that deploy.sh stages for
			// the service, including its wire protocol and cleanup.
			cmd := exec.Command("node", "--input-type=module", "-e",
				`import {waitForGateRelease} from "./gate-barrier.mjs"; await waitForGateRelease(process.argv[1]);`, runID)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("holder rendezvous: %v\n%s", err, out)
				w.WriteHeader(http.StatusInternalServerError)
			}
			return
		}
		if request.CredentialRef != "camera-admin-001" {
			t.Errorf("unexpected contender credential ref")
			return
		}
		close(contender)
		if !held.Load() {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"code":"permission_denied"}`)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"code":"resource_exhausted"}`)
	}))
	defer server.Close()
	checkConcurrentProbe(t, &octobusEnv{daemonBin: daemon, gatewayURL: server.URL})
	if _, err := os.Stat(filepath.Join(dir, "early-read")); !os.IsNotExist(err) {
		t.Error("gateway log read before the contender completed")
	}
}
