package domain

import (
	"errors"
	"regexp"
	"strings"
	"time"

	v1 "github.com/WangSongsen/reprobe/gen/go/reprobe/v1"
)

type AttemptKind string
type AttemptOutcome string
type AuthScheme string
type ErrorClass string

const (
	Anonymous            AttemptKind = "anonymous"
	HistoricalCredential AttemptKind = "historical_credential"
	NegativeControl      AttemptKind = "negative_control"

	Accepted        AttemptOutcome = "accepted"
	Rejected        AttemptOutcome = "rejected"
	Timeout         AttemptOutcome = "timeout"
	ConnectionError AttemptOutcome = "connection_error"
	ProtocolError   AttemptOutcome = "protocol_error"
	UnsupportedAuth AttemptOutcome = "unsupported_auth"

	Digest AuthScheme = "digest"
	Basic  AuthScheme = "basic"
	Other  AuthScheme = "other"

	DeadlineExceeded      ErrorClass = "deadline_exceeded"
	TotalBudgetExhausted  ErrorClass = "total_budget_exhausted"
	DNSFailure            ErrorClass = "dns_failure"
	ConnectionRefused     ErrorClass = "connection_refused"
	ConnectionReset       ErrorClass = "connection_reset"
	IOError               ErrorClass = "io_error"
	MalformedRTSP         ErrorClass = "malformed_rtsp"
	InvalidSDP            ErrorClass = "invalid_sdp"
	UnexpectedStatus      ErrorClass = "unexpected_status"
	ChallengeMismatch     ErrorClass = "challenge_mismatch"
	UnsupportedAuthScheme ErrorClass = "unsupported_auth_scheme"
)

// EvidenceBundle 是经过脱敏的 JSON artifact。RPC wire 类型由代码生成。
type EvidenceBundle struct {
	SchemaVersion     string    `json:"schema_version"`     // evidence schema 版本（"reprobe.evidence.v1"）
	EvidenceID        string    `json:"evidence_id"`        // 证据包唯一 ID（服务生成）
	RunID             string    `json:"run_id"`             // 回显请求的 run_id，调用方必须校验与请求一致，防止证据串包
	FingerprintKeyID  string    `json:"fingerprint_key_id"` // HMAC 指纹密钥的版本标识（非机密，用于密钥轮换与校验方选择）
	TargetFingerprint string    `json:"target_fingerprint"` // 目标的 HMAC-SHA-256 指纹（形如 hmac-sha256:<key_id>:<hex>），供证据链引用目标而不泄漏明文
	Probe             ProbeSpec `json:"probe"`              // 探测规格快照（协议、方法、预算），随证据一起封存
	Attempts          []Attempt `json:"attempts"`           // 三组因果尝试序列（匿名 → 历史凭据 → 负向对照）
	CollectorVersion  string    `json:"collector_version"`  // 采集器（rtsp-evidence 服务）版本
	CollectedAt       string    `json:"collected_at"`       // 采集时间戳（服务侧时钟）
}

type ProbeSpec struct {
	Protocol             string `json:"protocol"`                // 探测协议（"rtsp"）
	Method               string `json:"method"`                  // RTSP 方法（"DESCRIBE"）
	TimeoutMS            uint32 `json:"timeout_ms"`              // 单次往返超时（3000ms）
	CredentialGroups     uint32 `json:"credential_groups"`       // 凭据组数（3：匿名 / 历史凭据 / 负向对照）
	MaxNetworkRoundTrips uint32 `json:"max_network_round_trips"` // 最大网络往返次数（6）
}

type Attempt struct {
	ID               string         `json:"id"`                // 尝试唯一 ID
	Kind             AttemptKind    `json:"kind"`              // 尝试类别（匿名 / 历史凭据 / 负向对照）
	Outcome          AttemptOutcome `json:"outcome"`           // 尝试结果
	RTSPStatus       *uint32        `json:"rtsp_status"`       // RTSP 状态码（仅当收到响应时存在，如 401/200）
	AuthScheme       *AuthScheme    `json:"auth_scheme"`       // 目标要求的认证方案（仅当目标发出挑战时存在）
	RealmFingerprint *string        `json:"realm_fingerprint"` // 认证 realm 的 HMAC 指纹；三组尝试的 realm 指纹一致性是判定依据之一
	SDPValid         *bool          `json:"sdp_valid"`         // 仅当响应携带可评估的 SDP 时存在；200 但 SDP 缺失或无效时为 false
	ErrorClass       *ErrorClass    `json:"error_class"`       // 错误类别；accepted 与 rejected 时缺席
	LatencyMS        *uint32        `json:"latency_ms"`        // 从拨号前到响应解析/失败的耗时（毫秒）；拨号从未开始时缺席
}

var (
	errInvalidEvidence = errors.New("invalid evidence bundle")
	digestHex          = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func fingerprint(s, key string) bool {
	hash, ok := strings.CutPrefix(s, "hmac-sha256:"+key+":")
	return ok && digestHex.MatchString(hash)
}

func ParseEvidenceBundle(raw []byte, expectedRunID string) (EvidenceBundle, error) {
	var b EvidenceBundle
	if !strictJSON(raw, &b) || ValidateEvidenceBundle(b, expectedRunID) != nil {
		return EvidenceBundle{}, errInvalidEvidence
	}
	return b, nil
}

func ValidateEvidenceBundle(b EvidenceBundle, expectedRunID string) error {
	order := [...]AttemptKind{Anonymous, HistoricalCredential, NegativeControl}
	want := ProbeSpec{Protocol: "rtsp", Method: "DESCRIBE", TimeoutMS: 3000, CredentialGroups: 3, MaxNetworkRoundTrips: 6}
	if b.SchemaVersion != "reprobe.evidence.v1" || !identifier.MatchString(b.EvidenceID) ||
		!identifier.MatchString(b.RunID) || b.RunID != expectedRunID || !identifier.MatchString(b.FingerprintKeyID) ||
		!fingerprint(b.TargetFingerprint, b.FingerprintKeyID) || b.Probe != want ||
		!identifier.MatchString(b.CollectorVersion) || canonicalTime(b.CollectedAt) == "" ||
		len(b.Attempts) == 0 || len(b.Attempts) > len(order) {
		return errInvalidEvidence
	}

	seen := map[string]bool{b.EvidenceID: true}
	var elapsed uint64
	for i, a := range b.Attempts {
		if a.Kind != order[i] || seen[a.ID] || !identifier.MatchString(a.ID) || !a.valid(b.FingerprintKeyID) {
			return errInvalidEvidence
		}
		seen[a.ID] = true
		// 终止性 outcome 结束整个序列。budget 截断可以留下一个有效前缀，
		// 即使最后记录的 attempt 是成功的。
		if i+1 < len(b.Attempts) && a.Outcome != Rejected && !(a.Kind == HistoricalCredential && a.Outcome == Accepted) {
			return errInvalidEvidence
		}
		if a.LatencyMS != nil {
			elapsed += uint64(*a.LatencyMS)
		}
	}
	// 这只是方法耗时的下界。DNS 和 preflight 未被计入，
	// 且一次已认证的 attempt 可能包含两次网络往返。
	if elapsed > 20000 {
		return errInvalidEvidence
	}
	return nil
}

func is[T comparable](p *T, v T) bool { return p != nil && *p == v }

func (a Attempt) valid(key string) bool {
	noAuth := a.AuthScheme == nil && a.RealmFingerprint == nil
	digest := is(a.AuthScheme, Digest) && a.RealmFingerprint != nil && fingerprint(*a.RealmFingerprint, key)
	if a.LatencyMS == nil && !is(a.ErrorClass, DNSFailure) && !is(a.ErrorClass, TotalBudgetExhausted) {
		return false
	}
	noResponse := a.RTSPStatus == nil && noAuth && a.SDPValid == nil
	switch a.Outcome {
	case Accepted:
		authOK := a.Kind == Anonymous && noAuth || a.Kind != Anonymous && digest
		return authOK && is(a.RTSPStatus, 200) && is(a.SDPValid, true) && a.ErrorClass == nil
	case Rejected:
		return digest && is(a.RTSPStatus, 401) && a.SDPValid == nil && a.ErrorClass == nil
	case Timeout:
		return noResponse && (is(a.ErrorClass, DeadlineExceeded) || is(a.ErrorClass, TotalBudgetExhausted))
	case ConnectionError:
		if is(a.ErrorClass, DNSFailure) {
			return noResponse && a.LatencyMS == nil && a.Kind == Anonymous
		}
		return noResponse && (is(a.ErrorClass, ConnectionRefused) || is(a.ErrorClass, ConnectionReset) || is(a.ErrorClass, IOError))
	case UnsupportedAuth:
		return is(a.RTSPStatus, 401) && (is(a.AuthScheme, Basic) || is(a.AuthScheme, Other)) &&
			a.RealmFingerprint == nil && a.SDPValid == nil && is(a.ErrorClass, UnsupportedAuthScheme)
	case ProtocolError:
		if a.ErrorClass == nil {
			return false
		}
		switch *a.ErrorClass {
		case InvalidSDP:
			return is(a.RTSPStatus, 200) && is(a.SDPValid, false) && (noAuth || a.Kind != Anonymous && digest)
		case UnexpectedStatus:
			return a.RTSPStatus != nil && *a.RTSPStatus >= 100 && *a.RTSPStatus <= 599 &&
				*a.RTSPStatus != 200 && *a.RTSPStatus != 401 && a.SDPValid == nil && (noAuth || a.Kind != Anonymous && digest)
		case ChallengeMismatch:
			return is(a.RTSPStatus, 401) && digest && a.SDPValid == nil
		case MalformedRTSP:
			return noResponse || is(a.RTSPStatus, 401) && a.SDPValid == nil && noAuth
		}
	}
	return false
}

// EvidenceFromProto 对生成值做快照，保留可选字段是否有值。
// 未知的枚举名会像本地 JSON 中的未知字符串一样使校验失败。
func EvidenceFromProto(w *v1.EvidenceBundle, expectedRunID string) (EvidenceBundle, error) {
	if w == nil || w.Probe == nil || w.CollectedAt.CheckValid() != nil || len(w.Attempts) > 3 ||
		len(w.ProtoReflect().GetUnknown()) != 0 || len(w.Probe.ProtoReflect().GetUnknown()) != 0 ||
		len(w.CollectedAt.ProtoReflect().GetUnknown()) != 0 {
		return EvidenceBundle{}, errInvalidEvidence
	}
	p := w.Probe
	b := EvidenceBundle{
		SchemaVersion: w.SchemaVersion, EvidenceID: w.EvidenceId, RunID: w.RunId,
		FingerprintKeyID: w.FingerprintKeyId, TargetFingerprint: w.TargetFingerprint,
		Probe:            ProbeSpec{Protocol: p.Protocol, Method: p.Method, TimeoutMS: p.TimeoutMs, CredentialGroups: p.CredentialGroups, MaxNetworkRoundTrips: p.MaxNetworkRoundTrips},
		CollectorVersion: w.CollectorVersion, CollectedAt: w.CollectedAt.AsTime().Format(time.RFC3339Nano),
	}
	for _, item := range w.Attempts {
		if item == nil || len(item.ProtoReflect().GetUnknown()) != 0 {
			return EvidenceBundle{}, errInvalidEvidence
		}
		a := Attempt{
			ID:         item.Id,
			Kind:       AttemptKind(strings.ToLower(strings.TrimPrefix(item.Kind.String(), "ATTEMPT_KIND_"))),
			Outcome:    AttemptOutcome(strings.ToLower(strings.TrimPrefix(item.Outcome.String(), "ATTEMPT_OUTCOME_"))),
			RTSPStatus: copyValue(item.RtspStatus), RealmFingerprint: copyValue(item.RealmFingerprint),
			SDPValid: copyValue(item.SdpValid), LatencyMS: copyValue(item.LatencyMs),
		}
		if item.AuthScheme != nil {
			scheme := AuthScheme(strings.ToLower(strings.TrimPrefix(item.AuthScheme.String(), "AUTH_SCHEME_")))
			a.AuthScheme = &scheme
		}
		if item.ErrorClass != nil {
			class := ErrorClass(strings.ToLower(strings.TrimPrefix(item.ErrorClass.String(), "ERROR_CLASS_")))
			a.ErrorClass = &class
		}
		b.Attempts = append(b.Attempts, a)
	}
	if err := ValidateEvidenceBundle(b, expectedRunID); err != nil {
		return EvidenceBundle{}, err
	}
	return b, nil
}

func copyValue[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
