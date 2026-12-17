package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	v1 "github.com/WangSongsen/reprobe/gen/go/reprobe/v1"
	"github.com/WangSongsen/reprobe/gen/go/reprobe/v1/reprobev1connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// NewOctoBusRetestClient builds the Connect client for the OctoBus gateway.
// The bearer token and the per-run User-Agent are injected by the wrapping
// HTTP client: the gateway access log then correlates one run to one call
// (design §11.3). The client speaks only to the gateway; the service owns
// the target network.
func NewOctoBusRetestClient(baseURL, token string, inner *http.Client) (RetestClient, error) {
	if baseURL == "" || token == "" || inner == nil {
		return nil, fmt.Errorf("octobus client: base URL, token and HTTP client are required")
	}
	transport := connecthttp.NewTransport(&gatewayHTTPClient{inner: inner, token: token}, baseURL)
	generated := reprobev1connect.NewRTSPEvidenceServiceClient(connect.NewClient(transport))
	return &gatewayRetestClient{generated: generated}, nil
}

type gatewayRetestClient struct {
	generated reprobev1connect.RTSPEvidenceServiceClient
}

func (g *gatewayRetestClient) Retest(ctx context.Context, req *v1.RetestRTSPWeakCredentialRequest) (*v1.RetestRTSPWeakCredentialResponse, error) {
	return g.generated.RetestRTSPWeakCredential(ctx, req)
}

// gatewayHTTPClient decorates every gateway request with the capability
// token and the run-scoped User-Agent. The Connect default codec is JSON, so
// the run id is extracted from the request body; a request without an
// extractable run id still carries the token but no run-scoped agent.
type gatewayHTTPClient struct {
	inner *http.Client
	token string
}

func (g *gatewayHTTPClient) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+g.token)
	body, err := io.ReadAll(req.Body)
	if err != nil {
		// The body is partially consumed and the run id is unknowable:
		// fail closed instead of forwarding a corrupt request.
		return nil, fmt.Errorf("octobus client: read request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	var probe v1.RetestRTSPWeakCredentialRequest
	// The Connect transport negotiates the codec; decode by the
	// content type so the run id can be bound to the User-Agent.
	if strings.HasPrefix(req.Header.Get("Content-Type"), "application/json") {
		err = protojson.Unmarshal(body, &probe)
	} else {
		err = proto.Unmarshal(body, &probe)
	}
	if err == nil && probe.RunId != "" {
		req.Header.Set("User-Agent", "reprobe/"+probe.RunId)
	}
	return g.inner.Do(req)
}
