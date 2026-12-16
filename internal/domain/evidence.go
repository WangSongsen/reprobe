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

// EvidenceBundle is the redacted JSON artifact. The RPC wire type is generated.
type EvidenceBundle struct {
	SchemaVersion     string    `json:"schema_version"`
	EvidenceID        string    `json:"evidence_id"`
	RunID             string    `json:"run_id"`
	FingerprintKeyID  string    `json:"fingerprint_key_id"`
	TargetFingerprint string    `json:"target_fingerprint"`
	Probe             ProbeSpec `json:"probe"`
	Attempts          []Attempt `json:"attempts"`
	CollectorVersion  string    `json:"collector_version"`
	CollectedAt       string    `json:"collected_at"`
}

type ProbeSpec struct {
	Protocol             string `json:"protocol"`
	Method               string `json:"method"`
	TimeoutMS            uint32 `json:"timeout_ms"`
	CredentialGroups     uint32 `json:"credential_groups"`
	MaxNetworkRoundTrips uint32 `json:"max_network_round_trips"`
}

type Attempt struct {
	ID               string         `json:"id"`
	Kind             AttemptKind    `json:"kind"`
	Outcome          AttemptOutcome `json:"outcome"`
	RTSPStatus       *uint32        `json:"rtsp_status"`
	AuthScheme       *AuthScheme    `json:"auth_scheme"`
	RealmFingerprint *string        `json:"realm_fingerprint"`
	SDPValid         *bool          `json:"sdp_valid"`
	ErrorClass       *ErrorClass    `json:"error_class"`
	LatencyMS        *uint32        `json:"latency_ms"`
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
		// A terminal outcome ends the sequence. A budget cutoff can leave a
		// valid prefix even if the last recorded attempt was successful.
		if i+1 < len(b.Attempts) && a.Outcome != Rejected && !(a.Kind == HistoricalCredential && a.Outcome == Accepted) {
			return errInvalidEvidence
		}
		if a.LatencyMS != nil {
			elapsed += uint64(*a.LatencyMS)
		}
	}
	// This is only a lower bound on method duration. DNS and preflight are
	// excluded, and one authenticated attempt may include two round trips.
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

// EvidenceFromProto snapshots generated values, preserving optional presence.
// Unknown enum names fail the same checks as unknown strings in local JSON.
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
