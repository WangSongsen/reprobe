package artifacts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// Integrity-sensitive JSON is decoded strictly: unknown fields, duplicate
// keys, trailing data and non-string object keys are all rejected, so a
// modified marker or manifest can never pass by adding or shadowing members.
//
// Contract: DecodeStrict only enforces shape. It reports no error for a
// top-level JSON null (which decodes into a zero struct), so callers must
// always validate business invariants afterwards — every production call
// site pairs it with a valid() check before trusting the result.
var errMalformedJSON = errors.New("malformed json")

// DecodeStrict is the exported entry point of the strict decoder, so callers
// outside the artifacts package (e.g. the dispatcher's probe lease) share
// the same contract instead of maintaining a second parser.
func DecodeStrict(raw []byte, dst any) error {
	return decodeStrict(raw, dst)
}

func decodeStrict(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return errMalformedJSON
	}
	if err := checkUniqueKeys(bytes.NewReader(raw)); err != nil {
		return errMalformedJSON
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errMalformedJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return errMalformedJSON
	}
	return nil
}

func marshalStrict(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

func checkUniqueKeys(r io.Reader) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	return walkUnique(dec)
}

func walkUnique(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return errMalformedJSON
			}
			seen[key] = true
			if err := walkUnique(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := walkUnique(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return nil
	}
}
