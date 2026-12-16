package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	v1 "github.com/WangSongsen/reprobe/gen/go/reprobe/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestParseEvidenceBundle(t *testing.T) {
	t.Parallel()
	raw := fixture(t, "evidence")
	b, err := ParseEvidenceBundle(raw, "run-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Attempts) != 3 || b.Attempts[1].SDPValid == nil || !*b.Attempts[1].SDPValid {
		t.Fatalf("incorrect evidence decode: %+v", b)
	}
	if _, err := ParseEvidenceBundle(raw, "run-02"); err == nil {
		t.Error("accepted cross-run evidence")
	}
	for _, tc := range []struct{ old, next string }{
		{"evidence.v1", "evidence.v2"}, {"bundle-01", "ev-a"}, {"ev-h", "ev-n"}, {"ev-a", ""},
		{"run-01", "../run"}, {"hmac-sha256:v1", "hmac-sha256:v2"}, {"v1:bb", "v1:xb"}, {"v1:aa", "v1:a"},
		{"rtsp", "http"}, {"DESCRIBE", "PLAY"}, {"3000", "3001"}, {"groups\": 3", "groups\": 2"}, {"trips\": 6", "trips\": 7"},
		{"anonymous", "negative_control"}, {"negative_control", "historical_credential"}, {"historical_credential", "unknown"},
		{"rejected", "unknown"}, {"401", "403"}, {"200", "401"}, {"digest", "basic"}, {"true", "false"}, {"true", "null"},
		{`"error_class": null,`, ""}, {`"sdp_valid": null,`, ""}, {`"sdp_valid": null`, `"sdp_valid": false`},
		{`"error_class": null`, `"error_class": "io_error"`}, {`"latency_ms": 12`, `"latency_ms": null`},
		{`"latency_ms": 18`, `"latency_ms": 19990`}, {`"latency_ms": 12`, `"latency_ms": -1`},
		{"1.0.0", "rtsp://user@host"}, {"01Z", "01"}, {`"probe": {`, `"probe": {"body":"sensitive",`},
		{`"id":`, `"id":"other","id":`}, {`"id":`, `"Authorization":"sensitive","id":`},
		{`"id":`, `"username":"sensitive","id":`}, {`"id":`, `"password":"sensitive","id":`},
	} {
		if _, err := ParseEvidenceBundle(replace(t, raw, tc.old, tc.next), "run-01"); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Errorf("mutation %q -> %q gave %v, want redacted error", tc.old, tc.next, err)
		}
	}
	// Two round trips can take more than three seconds. Different realms
	// remain evidence for the evaluator, not a malformed artifact.
	raw = replace(t, raw, `"latency_ms": 18`, `"latency_ms": 5000`)
	if _, err := ParseEvidenceBundle(replace(t, raw, "v1:bb", "v1:cc"), "run-01"); err != nil {
		t.Fatal(err)
	}
}

func TestAttemptConditions(t *testing.T) {
	t.Parallel()
	b, err := ParseEvidenceBundle(fixture(t, "evidence"), "run-01")
	if err != nil {
		t.Fatal(err)
	}
	status := func(v uint32) *uint32 { return &v }
	auth := func(v AuthScheme) *AuthScheme { return &v }
	class := func(v ErrorClass) *ErrorClass { return &v }
	realm := b.Attempts[0].RealmFingerprint
	yes, no := true, false
	for _, tc := range []struct {
		name    string
		outcome AttemptOutcome
		code    *uint32
		scheme  *AuthScheme
		realm   *string
		sdp     *bool
		class   *ErrorClass
		latency *uint32
		valid   bool
	}{
		{"anonymous success", "accepted", status(200), nil, nil, &yes, nil, status(0), true},
		{"anonymous digest success", "accepted", status(200), auth("digest"), realm, &yes, nil, status(1), false},
		{"digest challenge", "rejected", status(401), auth("digest"), realm, nil, nil, status(1), true},
		{"missing realm", "rejected", status(401), auth("digest"), nil, nil, nil, status(1), false},
		{"deadline", "timeout", nil, nil, nil, nil, class("deadline_exceeded"), status(3000), true},
		{"before start", "timeout", nil, nil, nil, nil, class("total_budget_exhausted"), nil, true},
		{"during attempt", "timeout", nil, nil, nil, nil, class("total_budget_exhausted"), status(1), true},
		{"deadline without latency", "timeout", nil, nil, nil, nil, class("deadline_exceeded"), nil, false},
		{"timeout status", "timeout", status(401), nil, nil, nil, class("deadline_exceeded"), status(1), false},
		{"DNS", "connection_error", nil, nil, nil, nil, class("dns_failure"), nil, true},
		{"invented latency", "connection_error", nil, nil, nil, nil, class("dns_failure"), status(0), false},
		{"refused", "connection_error", nil, nil, nil, nil, class("connection_refused"), status(0), true},
		{"reset", "connection_error", nil, nil, nil, nil, class("connection_reset"), status(7), true},
		{"I/O", "connection_error", nil, nil, nil, nil, class("io_error"), status(3), true},
		{"missing class", "connection_error", nil, nil, nil, nil, nil, status(2), false},
		{"wrong class", "connection_error", nil, nil, nil, nil, class("invalid_sdp"), status(2), false},
		{"malformed", "protocol_error", nil, nil, nil, nil, class("malformed_rtsp"), status(2), true},
		{"invalid SDP", "protocol_error", status(200), nil, nil, &no, class("invalid_sdp"), status(2), true},
		{"missing SDP flag", "protocol_error", status(200), nil, nil, nil, class("invalid_sdp"), status(2), false},
		{"unexpected status", "protocol_error", status(454), nil, nil, nil, class("unexpected_status"), status(2), true},
		{"invalid status", "protocol_error", status(999), nil, nil, nil, class("unexpected_status"), status(2), false},
		{"contradictory status", "protocol_error", status(200), nil, nil, nil, class("unexpected_status"), status(2), false},
		{"mismatch", "protocol_error", status(401), auth("digest"), realm, nil, class("challenge_mismatch"), status(2), true},
		{"free text", "protocol_error", nil, nil, nil, nil, class("free text"), status(2), false},
		{"basic", "unsupported_auth", status(401), auth("basic"), nil, nil, class("unsupported_auth_scheme"), status(2), true},
		{"other", "unsupported_auth", status(401), auth("other"), nil, nil, class("unsupported_auth_scheme"), status(2), true},
		{"digest supported", "unsupported_auth", status(401), auth("digest"), realm, nil, class("unsupported_auth_scheme"), status(2), false},
		{"missing scheme", "unsupported_auth", status(401), nil, nil, nil, class("unsupported_auth_scheme"), status(2), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := b
			a := Attempt{ID: "id", Kind: "anonymous", Outcome: tc.outcome, RTSPStatus: tc.code, AuthScheme: tc.scheme, RealmFingerprint: tc.realm, SDPValid: tc.sdp, ErrorClass: tc.class, LatencyMS: tc.latency}
			prefix.Attempts = []Attempt{a}
			err := ValidateEvidenceBundle(prefix, "run-01")
			if (err == nil) != tc.valid {
				t.Fatalf("ValidateEvidenceBundle(%s) = %v, want valid %t", tc.name, err, tc.valid)
			}
			if tc.valid && tc.outcome != "rejected" {
				prefix.Attempts = append(prefix.Attempts, b.Attempts[1])
				if ValidateEvidenceBundle(prefix, "run-01") == nil {
					t.Error("accepted attempts after terminal outcome")
				}
			}
		})
	}
	for n := range 4 {
		prefix := b
		prefix.Attempts = b.Attempts[:n]
		if err := ValidateEvidenceBundle(prefix, "run-01"); (err == nil) != (n > 0) {
			t.Errorf("prefix length %d gave %v", n, err)
		}
	}
	b.Attempts = append(b.Attempts, b.Attempts[2])
	if ValidateEvidenceBundle(b, "run-01") == nil {
		t.Error("accepted excess attempt")
	}
}

func TestEvidenceFromProto(t *testing.T) {
	t.Parallel()
	wire := func() *v1.EvidenceBundle {
		code, zero, invalid := uint32(200), uint32(0), false
		return &v1.EvidenceBundle{
			SchemaVersion: "reprobe.evidence.v1", EvidenceId: "ev", RunId: "run-01", FingerprintKeyId: "v1",
			TargetFingerprint: "hmac-sha256:v1:" + strings.Repeat("a", 64),
			Probe:             &v1.ProbeSpec{Protocol: "rtsp", Method: "DESCRIBE", TimeoutMs: 3000, CredentialGroups: 3, MaxNetworkRoundTrips: 6},
			Attempts:          []*v1.Attempt{{Id: "a", Kind: v1.AttemptKind_ATTEMPT_KIND_ANONYMOUS, Outcome: v1.AttemptOutcome_ATTEMPT_OUTCOME_PROTOCOL_ERROR, RtspStatus: &code, SdpValid: &invalid, ErrorClass: v1.ErrorClass_ERROR_CLASS_INVALID_SDP.Enum(), LatencyMs: &zero}},
			CollectorVersion:  "1.0.0", CollectedAt: timestamppb.New(time.Unix(1234, 567)),
		}
	}
	w := wire()
	b, err := EvidenceFromProto(w, "run-01")
	if err != nil {
		t.Fatal(err)
	}
	*w.Attempts[0].SdpValid = true
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"sdp_valid":false`, `"latency_ms":0`, `"auth_scheme":null`, `"realm_fingerprint":null`, "1970-01-01T00:20:34.000000567Z"} {
		if !strings.Contains(string(raw), s) {
			t.Errorf("missing %s from converted evidence %s", s, raw)
		}
	}
	if _, err := ParseEvidenceBundle(raw, "run-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := EvidenceFromProto(nil, "run-01"); err == nil {
		t.Error("accepted nil bundle")
	}
	for name, mutate := range map[string]func(*v1.EvidenceBundle){
		"run":             func(w *v1.EvidenceBundle) { w.RunId = "run-02" },
		"probe":           func(w *v1.EvidenceBundle) { w.Probe = nil },
		"nil time":        func(w *v1.EvidenceBundle) { w.CollectedAt = nil },
		"bad time":        func(w *v1.EvidenceBundle) { w.CollectedAt.Nanos = -1 },
		"nil attempt":     func(w *v1.EvidenceBundle) { w.Attempts[0] = nil },
		"unknown kind":    func(w *v1.EvidenceBundle) { w.Attempts[0].Kind = 99 },
		"zero outcome":    func(w *v1.EvidenceBundle) { w.Attempts[0].Outcome = 0 },
		"missing sdp":     func(w *v1.EvidenceBundle) { w.Attempts[0].SdpValid = nil },
		"missing latency": func(w *v1.EvidenceBundle) { w.Attempts[0].LatencyMs = nil },
		"missing class":   func(w *v1.EvidenceBundle) { w.Attempts[0].ErrorClass = nil },
		"unknown class":   func(w *v1.EvidenceBundle) { *w.Attempts[0].ErrorClass = 99 },
		"zero scheme":     func(w *v1.EvidenceBundle) { w.Attempts[0].AuthScheme = v1.AuthScheme_AUTH_SCHEME_UNSPECIFIED.Enum() },
		"unknown field":   func(w *v1.EvidenceBundle) { w.Attempts[0].ProtoReflect().SetUnknown([]byte{0x78, 1}) },
	} {
		w := wire()
		mutate(w)
		if _, err := EvidenceFromProto(w, "run-01"); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
