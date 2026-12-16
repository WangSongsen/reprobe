package artifacts

import (
	"errors"
	"testing"
)

// strictDoc is the decode target for the direct decodeStrict tests. The shape
// only matters for the unknown-field rejection, which requires a struct dst.
type strictDoc struct {
	SchemaVersion string `json:"schema_version"`
	RunID         string `json:"run_id"`
}

// TestDecodeStrictRejections covers every safety-rejection branch of
// decodeStrict directly: duplicate keys, unknown fields, trailing data and
// non-UTF-8 input must all fail with errMalformedJSON, and a well-formed
// document must decode. These branches are the first line of defense against
// a modified marker or manifest smuggling extra members past verification,
// so they must not be covered only indirectly through tamper tests.
func TestDecodeStrictRejections(t *testing.T) {
	valid := []byte(`{"schema_version":"reprobe.test.v1","run_id":"run-1"}`)
	cases := []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"valid document", valid, true},
		{"duplicate keys", []byte(`{"schema_version":"a","schema_version":"b","run_id":"r"}`), false},
		{"unknown field", []byte(`{"schema_version":"a","run_id":"r","evil":true}`), false},
		{"trailing garbage", append(append([]byte{}, valid...), " garbage"...), false},
		{"trailing second value", append(append([]byte{}, valid...), ` {"run_id":"r2"}`...), false},
		{"non utf-8", []byte{'{', '"', 'a', '"', ':', 0xff, '}'}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc strictDoc
			err := decodeStrict(tc.raw, &doc)
			if tc.ok {
				if err != nil {
					t.Fatalf("decodeStrict: err = %v, want nil", err)
				}
				if doc.SchemaVersion != "reprobe.test.v1" || doc.RunID != "run-1" {
					t.Fatalf("decoded doc = %+v, want the valid fields", doc)
				}
				return
			}
			if !errors.Is(err, errMalformedJSON) {
				t.Fatalf("decodeStrict: err = %v, want errMalformedJSON", err)
			}
		})
	}
}

// Top-level null decodes into a zero struct without error: rejecting it is a
// business invariant owned by the caller (the valid() checks), not by
// decodeStrict's shape enforcement.
func TestDecodeStrictTopLevelNullNeedsCallerValidation(t *testing.T) {
	var doc strictDoc
	if err := decodeStrict([]byte("null"), &doc); err != nil {
		t.Fatalf("decodeStrict(null): err = %v, want nil (caller validates)", err)
	}
	if doc.SchemaVersion != "" || doc.RunID != "" {
		t.Fatalf("decodeStrict(null): doc = %+v, want zero value", doc)
	}
}
