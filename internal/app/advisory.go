package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/domain"
)

// Advisory schema constants (design §5.4): the model output may reference
// evidence and add free text, and nothing else.
const (
	advisorySchemaVersion = "reprobe.advisory.v1"
	maxAdvisoryBytes      = 64 << 10
	maxSummaryRunes       = 8192
)

var evidenceRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// advisoryInput is the strict wire contract for the LLM output. Unknown
// fields — verdict, reason_code, run ids, targets, anything — are rejected
// by the strict decoder.
type advisoryInput struct {
	SchemaVersion string   `json:"schema_version"`
	EvidenceRefs  []string `json:"evidence_refs,omitempty"`
	Summary       string   `json:"summary"`
}

// RunAdvisorySubmit validates the model output against the advisory contract
// and stages it for the run. Deterministic fields are unreachable by
// construction: they are not part of the schema.
func RunAdvisorySubmit(env Env, runID string, raw []byte) error {
	if !handleRe.MatchString(runID) || runID == "." || runID == ".." {
		return fmt.Errorf("invalid run id %q", runID)
	}
	if len(raw) > maxAdvisoryBytes {
		return fmt.Errorf("advisory exceeds %d bytes", maxAdvisoryBytes)
	}
	var input advisoryInput
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		return fmt.Errorf("advisory schema: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return fmt.Errorf("advisory schema: %w", err)
	}
	if input.SchemaVersion != advisorySchemaVersion {
		return fmt.Errorf("advisory schema version mismatch")
	}
	if !utf8.ValidString(input.Summary) || len([]rune(input.Summary)) > maxSummaryRunes ||
		strings.TrimSpace(input.Summary) == "" {
		return fmt.Errorf("advisory summary invalid")
	}
	for _, ref := range input.EvidenceRefs {
		if !evidenceRefRe.MatchString(ref) {
			return fmt.Errorf("advisory evidence ref %q invalid", ref)
		}
	}

	store, err := env.Store()
	if err != nil {
		return err
	}
	taskRaw, evidenceRaw, _, err := store.Core(runID)
	if err != nil {
		return err
	}
	bundle, err := domain.ParseEvidenceBundle(evidenceRaw, runID)
	if err != nil {
		return err
	}
	ids := map[string]bool{bundle.EvidenceID: true}
	for _, a := range bundle.Attempts {
		ids[a.ID] = true
	}
	for _, ref := range input.EvidenceRefs {
		if !ids[ref] {
			return fmt.Errorf("advisory references unknown evidence %q", ref)
		}
	}
	task, err := domain.ParseRetestTask(taskRaw)
	if err != nil {
		return err
	}
	_, hash, err := domain.NormalizeTask(task)
	if err != nil {
		return err
	}
	rules, err := env.Rules()
	if err != nil {
		return err
	}
	run, action, err := store.Begin(task.TaskID, hash, rules.KnowledgeVersion())
	if err != nil {
		return err
	}
	if action == artifacts.ActionReuse {
		return fmt.Errorf("run %s is already completed", run.ID())
	}
	return run.StageAdvisory(raw)
}

// ensureEOF rejects trailing garbage after the first JSON value.
func ensureEOF(dec *json.Decoder) error {
	if dec.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}
