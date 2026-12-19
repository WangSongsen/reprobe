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

// NewOctoBusRetestClient 构建面向 OctoBus gateway 的 Connect 客户端。
// bearer token 与按 run 区分的 User-Agent 由外层 HTTP 客户端注入：这样
// gateway 访问日志即可把一个 run 关联到一次调用（设计 §11.3）。该客户端
// 只与 gateway 通信；目标网络由服务侧负责。
func NewOctoBusRetestClient(baseURL, token string, inner *http.Client) (RetestClient, error) {
	if baseURL == "" || token == "" || inner == nil {
		return nil, fmt.Errorf("octobus client: base URL, token and HTTP client are required")
	}
	transport := connecthttp.NewTransport(&gatewayHTTPClient{inner: inner, token: token}, baseURL)
	generated := reprobev1connect.NewRTSPEvidenceServiceClient(connect.NewClient(transport))
	return &gatewayRetestClient{generated: generated}, nil
}

type gatewayRetestClient struct {
	generated reprobev1connect.RTSPEvidenceServiceClient // 代码生成的 Connect 服务客户端
}

func (g *gatewayRetestClient) Retest(ctx context.Context, req *v1.RetestRTSPWeakCredentialRequest) (*v1.RetestRTSPWeakCredentialResponse, error) {
	return g.generated.RetestRTSPWeakCredential(ctx, req)
}

// gatewayHTTPClient 为每个 gateway 请求附加 capability token 和按 run
// 区分的 User-Agent。Connect 的默认编解码格式是 JSON，因此 run id 从
// 请求体中提取；无法提取 run id 的请求仍会携带 token，但没有按 run
// 区分的 agent。
type gatewayHTTPClient struct {
	inner *http.Client // 底层 HTTP 客户端（负责实际传输）
	token string       // capability token（注入 Authorization 头）
}

func (g *gatewayHTTPClient) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+g.token)
	body, err := io.ReadAll(req.Body)
	if err != nil {
		// 请求体已被部分消费，run id 无从得知：应 fail closed，
		// 而不是转发一个损坏的请求。
		return nil, fmt.Errorf("octobus client: read request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	var probe v1.RetestRTSPWeakCredentialRequest
	// Connect transport 会协商编解码格式；按 content type
	// 解码，以便把 run id 绑定到 User-Agent。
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
