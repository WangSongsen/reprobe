// Package report assembles the human and machine readable outputs from the
// deterministic core. Reports carry verdict, reason, rule metadata and
// evidence references only: target addresses, credential references and raw
// customer material never appear (design §8.2).
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

// SchemaVersion marks the report artifact contract.
const SchemaVersion = "reprobe.report.v1"

// Advisory is the non-authoritative model output, redacted and validated
// upstream. It may be nil: the deterministic result stands alone.
// NonAuthoritative is always true in a serialized report (design §5.4):
// consumers must never mistake the advisory for the deterministic section.
type Advisory struct {
	NonAuthoritative bool     `json:"non_authoritative"`
	Summary          string   `json:"summary"`
	EvidenceRefs     []string `json:"evidence_refs,omitempty"`
}

// Report is the assembled, redacted finding for one run.
type Report struct {
	SchemaVersion     string     `json:"schema_version"`
	RunID             string     `json:"run_id"`
	TaskID            string     `json:"task_id"`
	Verdict           string     `json:"verdict"`
	ReasonCode        string     `json:"reason_code"`
	EvidenceRefs      []string   `json:"evidence_refs"`
	KnowledgeRuleIDs  []string   `json:"knowledge_rule_ids"`
	KnowledgeVersion  string     `json:"knowledge_version"`
	EvaluatorVersion  string     `json:"evaluator_version"`
	AssetAlias        string     `json:"asset_alias,omitempty"`
	TargetFingerprint string     `json:"target_fingerprint"`
	Attempts          []attempt  `json:"attempts"`
	RuleNotes         []ruleNote `json:"rule_notes"`
	Limitations       []string   `json:"limitations"`
	Advisory          *Advisory  `json:"advisory,omitempty"`
	GeneratedAt       string     `json:"generated_at"`
}

type attempt struct {
	Kind        string `json:"kind"`
	Outcome     string `json:"outcome"`
	RTSPStatus  string `json:"rtsp_status,omitempty"`
	AuthScheme  string `json:"auth_scheme,omitempty"`
	ErrorClass  string `json:"error_class,omitempty"`
	LatencyMS   string `json:"latency_ms,omitempty"`
	RealmFinger string `json:"realm_fingerprint"`
}

type ruleNote struct {
	RuleID              string   `json:"rule_id"`
	Scope               []string `json:"scope,omitempty"`
	KnownFalsePositives []string `json:"known_false_positives,omitempty"`
	KnownFalseNegatives []string `json:"known_false_negatives,omitempty"`
	BypassNotes         []string `json:"bypass_notes,omitempty"`
}

// Build validates the cross-artifact references and assembles the report.
// The advisory, when present, is carried verbatim but never folded into the
// deterministic section.
func Build(task domain.RetestTask, bundle domain.EvidenceBundle, result domain.RetestResult, rules *evaluator.RuleSet, advisory *Advisory, assetAlias, evaluatorVersion string) (Report, error) {
	if rules == nil {
		return Report{}, fmt.Errorf("report: missing rule set")
	}
	evidenceIDs := map[string]bool{bundle.EvidenceID: true}
	for _, a := range bundle.Attempts {
		evidenceIDs[a.ID] = true
	}
	for _, ref := range result.EvidenceRefs {
		if !evidenceIDs[ref] {
			return Report{}, fmt.Errorf("report: orphan evidence ref %q", ref)
		}
	}
	if advisory != nil {
		for _, ref := range advisory.EvidenceRefs {
			if !evidenceIDs[ref] {
				return Report{}, fmt.Errorf("report: advisory references unknown evidence %q", ref)
			}
		}
		// The marker is forced here, not trusted from the caller: every
		// serialized advisory must carry non_authoritative=true (design §5.4).
		marked := *advisory
		marked.NonAuthoritative = true
		advisory = &marked
	}
	var notes []ruleNote
	for _, id := range result.KnowledgeRuleIDs {
		meta, ok := rules.RuleMeta(id)
		if !ok {
			return Report{}, fmt.Errorf("report: rule %q missing from knowledge pack", id)
		}
		notes = append(notes, ruleNote{
			RuleID:              id,
			Scope:               meta.Scope,
			KnownFalsePositives: meta.KnownFalsePositives,
			KnownFalseNegatives: meta.KnownFalseNegatives,
			BypassNotes:         meta.BypassNotes,
		})
	}
	// Deterministic ordering is part of the byte-stable report contract:
	// rule notes are always emitted sorted by rule id, regardless of the
	// order the evaluator recorded them in.
	SortRuleNotes(notes)
	var attempts []attempt
	for _, a := range bundle.Attempts {
		attempts = append(attempts, attempt{
			Kind:        string(a.Kind),
			Outcome:     string(a.Outcome),
			RTSPStatus:  u32str(a.RTSPStatus),
			AuthScheme:  enumStr(a.AuthScheme),
			ErrorClass:  enumStr(a.ErrorClass),
			LatencyMS:   u32str(a.LatencyMS),
			RealmFinger: enumStr(a.RealmFingerprint),
		})
	}
	return Report{
		SchemaVersion:     SchemaVersion,
		RunID:             result.RunID,
		TaskID:            result.TaskID,
		Verdict:           string(result.Verdict),
		ReasonCode:        result.ReasonCode,
		EvidenceRefs:      result.EvidenceRefs,
		KnowledgeRuleIDs:  result.KnowledgeRuleIDs,
		KnowledgeVersion:  result.KnowledgeVersion,
		EvaluatorVersion:  evaluatorVersion,
		AssetAlias:        assetAlias,
		TargetFingerprint: bundle.TargetFingerprint,
		Attempts:          attempts,
		RuleNotes:         notes,
		Limitations:       limitations(result.Verdict),
		Advisory:          advisory,
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

// JSON serializes the machine readable report.
func (r Report) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// Markdown renders the human readable report. The advisory section is
// visually separated and explicitly marked non-authoritative (design §5.4).
func (r Report) Markdown() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# RTSP 弱口令复测报告\n\n")
	fmt.Fprintf(&b, "**Run ID:** `%s`\n\n", r.RunID)
	fmt.Fprintf(&b, "**资产别名:** %s\n\n", orDash(r.AssetAlias))
	fmt.Fprintf(&b, "**目标指纹:** `%s`\n\n", r.TargetFingerprint)
	fmt.Fprintf(&b, "## 确定性结论\n\n")
	fmt.Fprintf(&b, "- **判定:** `%s`\n", r.Verdict)
	fmt.Fprintf(&b, "- **原因码:** `%s`\n", r.ReasonCode)
	fmt.Fprintf(&b, "- **知识规则:** %s（知识包版本 `%s`，评估器 `%s`）\n\n",
		strings.Join(r.KnowledgeRuleIDs, ", "), r.KnowledgeVersion, r.EvaluatorVersion)
	b.WriteString("### 证据摘要\n\n")
	b.WriteString("| 尝试 | 结果 | RTSP | 认证方式 | 错误类别 | 耗时(ms) | realm 指纹 |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, a := range r.Attempts {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
			a.Kind, a.Outcome, orDash(a.RTSPStatus), orDash(a.AuthScheme), orDash(a.ErrorClass), orDash(a.LatencyMS), orDash(a.RealmFinger))
	}
	b.WriteString("\n### 规则说明\n\n")
	for _, n := range r.RuleNotes {
		fmt.Fprintf(&b, "**%s**\n\n", n.RuleID)
		if len(n.Scope) > 0 {
			fmt.Fprintf(&b, "- 适用范围: %s\n", strings.Join(n.Scope, ", "))
		}
		for _, fp := range n.KnownFalsePositives {
			fmt.Fprintf(&b, "- 已知误报: %s\n", fp)
		}
		for _, fn := range n.KnownFalseNegatives {
			fmt.Fprintf(&b, "- 已知漏报: %s\n", fn)
		}
		for _, bp := range n.BypassNotes {
			fmt.Fprintf(&b, "- 绕过注意: %s\n", bp)
		}
		b.WriteString("\n")
	}
	b.WriteString("### 结论边界\n\n")
	for _, l := range r.Limitations {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	if r.Advisory != nil {
		b.WriteString("\n---\n\n## LLM 建议（非判定内容，不改变上述确定性结论）\n\n")
		fmt.Fprintf(&b, "%s\n\n", r.Advisory.Summary)
		fmt.Fprintf(&b, "引用证据: %s\n", strings.Join(r.Advisory.EvidenceRefs, ", "))
	} else {
		b.WriteString("\n---\n\n## LLM 建议\n\n（本次运行未生成建议，确定性结论不受影响。）\n")
	}
	fmt.Fprintf(&b, "\n生成时间: %s\n", r.GeneratedAt)
	return b.Bytes()
}

// limitations states what each verdict does and does not prove.
func limitations(verdict domain.Verdict) []string {
	base := []string{"本结论仅针对本次运行所引用的证据与该历史发现，不代表目标设备的整体安全状态。"}
	switch verdict {
	case domain.Fixed:
		return append(base, "`fixed` 仅表示输入的历史凭据在本次、该路径、该授权范围内未再次成立。")
	case domain.Inconclusive:
		return append(base, "证据不足或不可比，需人工复核后重新安排复测。")
	case domain.Unauthorized:
		return append(base, "目标无需凭据即可访问，原弱口令结论应被未授权访问取代，不能归因于任何具体凭据。")
	default:
		return append(base, "历史凭据对认证结果具有因果贡献的证据成立（匿名与控制组为证）。")
	}
}

func u32str(p *uint32) string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%d", *p)
}

func enumStr[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// SortRuleNotes keeps deterministic ordering for byte-stable reports.
func SortRuleNotes(notes []ruleNote) {
	sort.Slice(notes, func(i, j int) bool { return notes[i].RuleID < notes[j].RuleID })
}
