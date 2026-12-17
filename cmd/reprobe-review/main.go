// Command reprobe-review evaluates the pinned synthetic evidence bundle.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

const (
	approvedEvidenceID    = "bundle-01"
	approvedEvidenceRunID = "run-01"
	maxFixtureBytes       = 256 << 10

	taskSHA256     = "39be42082d2f49f77a75e49d98933af0c03659a4f957ed5b147dbc5337ed5602"
	evidenceSHA256 = "79c10e6e634bc6e4a4959dfae2a52ce7236c92ed3d0530536720854d05a6255c"
	rulesSHA256    = "9d3a94463cf11153a640805d22874260728711e6849a44b239ecb71b11f4117f"
)

var (
	runIDPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	errFixtureRead     = errors.New("FIXTURE_UNREADABLE")
	errFixturePin      = errors.New("FIXTURE_INTEGRITY")
	errFixtureValidate = errors.New("FIXTURE_INVALID")
)

type reviewResult struct {
	RunID            string         `json:"runId"`
	EvidenceID       string         `json:"evidenceId"`
	EvidenceRunID    string         `json:"evidenceRunId"`
	Verdict          domain.Verdict `json:"verdict"`
	ReasonCode       string         `json:"reasonCode"`
	EvidenceRefs     []string       `json:"evidenceRefs"`
	RuleIDs          []string       `json:"ruleIds"`
	KnowledgeVersion string         `json:"knowledgeVersion"`
	Synthetic        bool           `json:"synthetic"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reprobe-review", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	fixtureDir := singleStringFlag(flags, "fixture-dir", "trusted process fixture directory")
	runID := singleStringFlag(flags, "run-id", "review correlation ID")
	evidenceID := singleStringFlag(flags, "evidence-id", "approved evidence bundle ID")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *fixtureDir == "" ||
		!runIDPattern.MatchString(*runID) || *evidenceID != approvedEvidenceID {
		fmt.Fprintln(stderr, "INVALID_REQUEST")
		return 2
	}

	result, err := review(*fixtureDir, *runID)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, "RESULT_WRITE_FAILED")
		return 3
	}
	return 0
}

func singleStringFlag(flags *flag.FlagSet, name, usage string) *string {
	var value string
	var seen bool
	flags.Func(name, usage, func(input string) error {
		if seen {
			return errors.New("duplicate flag")
		}
		seen = true
		value = input
		return nil
	})
	return &value
}

func review(dir, runID string) (reviewResult, error) {
	taskRaw, err := readPinnedFixture(dir, "task.json", taskSHA256)
	if err != nil {
		return reviewResult{}, err
	}
	evidenceRaw, err := readPinnedFixture(dir, "evidence.json", evidenceSHA256)
	if err != nil {
		return reviewResult{}, err
	}
	rulesRaw, err := readPinnedFixture(dir, "rules.json", rulesSHA256)
	if err != nil {
		return reviewResult{}, err
	}

	task, err := domain.ParseRetestTask(taskRaw)
	if err != nil {
		return reviewResult{}, errFixtureValidate
	}
	_, taskHash, err := domain.NormalizeTask(task)
	if err != nil {
		return reviewResult{}, errFixtureValidate
	}
	bundle, err := domain.ParseEvidenceBundle(evidenceRaw, approvedEvidenceRunID)
	if err != nil || bundle.EvidenceID != approvedEvidenceID {
		return reviewResult{}, errFixtureValidate
	}
	rules, err := evaluator.LoadRuleSet(rulesRaw)
	if err != nil {
		return reviewResult{}, errFixtureValidate
	}
	decision, err := evaluator.Evaluate(rules, bundle)
	if err != nil {
		return reviewResult{}, errFixtureValidate
	}

	// Bind the decision to the fixture's source run and a deterministic timestamp
	// before projecting the public fields with the caller's correlation ID.
	binding := domain.RetestResult{
		SchemaVersion:      "reprobe.result.v1",
		TaskID:             task.TaskID,
		RunID:              bundle.RunID,
		Verdict:            decision.Verdict,
		ReasonCode:         decision.ReasonCode,
		EvidenceRefs:       decision.EvidenceRefs,
		KnowledgeRuleIDs:   decision.KnowledgeRuleIDs,
		KnowledgeVersion:   decision.KnowledgeVersion,
		EvaluatorVersion:   "0.1.0",
		NormalizedTaskHash: taskHash,
		EvaluatedAt:        bundle.CollectedAt,
	}
	if err := domain.ValidateResultBinding(binding, task, bundle); err != nil {
		return reviewResult{}, errFixtureValidate
	}
	return reviewResult{
		RunID: runID, EvidenceID: bundle.EvidenceID, EvidenceRunID: bundle.RunID,
		Verdict: decision.Verdict, ReasonCode: decision.ReasonCode, EvidenceRefs: decision.EvidenceRefs,
		RuleIDs: decision.KnowledgeRuleIDs, KnowledgeVersion: decision.KnowledgeVersion, Synthetic: true,
	}, nil
}

func readPinnedFixture(dir, name, digest string) ([]byte, error) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFixtureBytes {
		return nil, errFixtureRead
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errFixtureRead
	}
	defer file.Close()

	raw, err := io.ReadAll(io.LimitReader(file, maxFixtureBytes+1))
	if err != nil || len(raw) > maxFixtureBytes {
		return nil, errFixtureRead
	}
	actual := sha256.Sum256(raw)
	if hex.EncodeToString(actual[:]) != digest {
		return nil, errFixturePin
	}
	return raw, nil
}
