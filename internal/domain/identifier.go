package domain

// ValidIdentifier reports whether s is a safe identifier for tasks, runs,
// evidence references and artifact names: 1 to 64 bytes, starting with an
// alphanumeric and continuing with alphanumerics, dots, dashes and
// underscores only. It is the single source for identifier syntax across
// packages; the required alphanumeric first byte already excludes the
// traversal names "." and "..", so no separate comparison is needed.
func ValidIdentifier(s string) bool {
	return identifier.MatchString(s)
}
