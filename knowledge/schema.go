// Package knowledge exposes the versioned, machine-readable rule contract.
package knowledge

import (
	"bytes"
	_ "embed"
)

//go:embed rules.schema.json
var rulesSchema []byte

// RulesSchema returns a copy so callers cannot mutate the embedded contract.
func RulesSchema() []byte {
	return bytes.Clone(rulesSchema)
}
