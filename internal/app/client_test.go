package app

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "github.com/WangSongsen/reprobe/gen/go/reprobe/v1"
)

var errBoom = errors.New("boom")

type roundTripFunc struct {
	fn func(*http.Request) (*http.Response, error)
}

func (f *roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f.fn(req) }

// TestGatewayClientInjectsAuthAndRunScopedUserAgent proves, offline, that
// every OctoBus call carries the capability token and a User-Agent binding
// one run id to one gateway call (design §11.3).
func TestGatewayClientInjectsAuthAndRunScopedUserAgent(t *testing.T) {
	t.Parallel()
	var gotAuth, gotUA string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound) // body shape is irrelevant for header assertions
	}))
	defer server.Close()

	client, err := NewOctoBusRetestClient(server.URL, "capset-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = client.Retest(t.Context(), &v1.RetestRTSPWeakCredentialRequest{RunId: "run-abc123"})
	if gotAuth != "Bearer capset-token" {
		t.Fatalf("Authorization = %q, want bearer token", gotAuth)
	}
	if gotUA != "reprobe/run-abc123" {
		t.Fatalf("User-Agent = %q, want reprobe/run-abc123", gotUA)
	}
}

// TestGatewayClientNoRunIDStillCarriesToken keeps the token invariant even
// when the body cannot be inspected.
func TestGatewayClientNoRunIDStillCarriesToken(t *testing.T) {
	t.Parallel()
	var gotAuth, gotUA string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	client, err := NewOctoBusRetestClient(server.URL, "capset-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = client.Retest(t.Context(), &v1.RetestRTSPWeakCredentialRequest{})
	if gotAuth != "Bearer capset-token" {
		t.Fatalf("Authorization = %q, want bearer token", gotAuth)
	}
	if strings.Contains(gotUA, "run-") {
		t.Fatalf("User-Agent leaked a run id without a body: %q", gotUA)
	}
}

// TestNewOctoBusRetestClientRejectsIncompleteConfig fails closed.
func TestNewOctoBusRetestClientRejectsIncompleteConfig(t *testing.T) {
	t.Parallel()
	if _, err := NewOctoBusRetestClient("", "t", http.DefaultClient); err == nil {
		t.Fatal("empty base URL accepted")
	}
	if _, err := NewOctoBusRetestClient("http://x", "", http.DefaultClient); err == nil {
		t.Fatal("empty token accepted")
	}
	if _, err := NewOctoBusRetestClient("http://x", "t", nil); err == nil {
		t.Fatal("nil HTTP client accepted")
	}
}

// failingBody fails after yielding a few bytes, simulating a torn request
// body from the Connect transport.
type failingBody struct {
	remaining int
}

func (f *failingBody) Read(p []byte) (int, error) {
	if f.remaining == 0 {
		return 0, errBoom
	}
	n := min(len(p), f.remaining)
	f.remaining -= n
	return n, nil
}

func (f *failingBody) Close() error { return nil }

// TestGatewayClientFailsClosedOnBrokenBody pins the ReadAll failure branch:
// a torn request body must fail the gateway call, never be forwarded half
// consumed to the service.
func TestGatewayClientFailsClosedOnBrokenBody(t *testing.T) {
	t.Parallel()
	var innerCalls int
	inner := &roundTripFunc{fn: func(*http.Request) (*http.Response, error) {
		innerCalls++
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	}}
	gateway := &gatewayHTTPClient{inner: &http.Client{Transport: inner}, token: "capset-token"}
	req, err := http.NewRequest(http.MethodPost, "http://gateway.example/retest", &failingBody{remaining: 8})
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if _, err := gateway.Do(req); err == nil {
		t.Fatal("gateway forwarded a torn request body")
	}
	if innerCalls != 0 {
		t.Fatalf("inner transport reached %d times, want 0", innerCalls)
	}
}
