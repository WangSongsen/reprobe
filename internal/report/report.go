// Package report 从确定性 core 组装人可读与机器可读的输出。
// report 只携带 verdict、原因、规则元数据与 evidence 引用：目标地址、
// 凭据引用和原始客户资料绝不出现（设计 §8.2）。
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

// SchemaVersion 标记 report artifact 的契约。
const SchemaVersion = "reprobe.report.v1"

// Advisory 是上游已脱敏并校验的非权威模型输出。它可以为 nil：
// 确定性结果可独立成立。在序列化后的 report 中，NonAuthoritative
// 恒为 true（设计 §5.4）：消费者绝不能把 advisory 误认为确定性部分。
type Advisory struct {
	NonAuthoritative bool     `json:"non_authoritative"`       // 序列化时恒为 true：消费者绝不能把 advisory 误认为确定性部分
	Summary          string   `json:"summary"`                 // 模型生成的自由文本摘要
	EvidenceRefs     []string `json:"evidence_refs,omitempty"` // 引用的 evidence/attempt ID
}

// Report 是单个 run 的已组装、已脱敏的发现。
type Report struct {
	SchemaVersion     string     `json:"schema_version"`        // report schema 版本（"reprobe.report.v1"）
	RunID             string     `json:"run_id"`                // 关联 run id
	TaskID            string     `json:"task_id"`               // 关联 task id
	Verdict           string     `json:"verdict"`               // 确定性判定
	ReasonCode        string     `json:"reason_code"`           // 判定原因码
	EvidenceRefs      []string   `json:"evidence_refs"`         // 判定所引用的 evidence/attempt ID
	KnowledgeRuleIDs  []string   `json:"knowledge_rule_ids"`    // 命中的知识规则 ID
	KnowledgeVersion  string     `json:"knowledge_version"`     // 知识包版本
	EvaluatorVersion  string     `json:"evaluator_version"`     // 评估器版本
	AssetAlias        string     `json:"asset_alias,omitempty"` // 目标别名（仅展示用，可为空）
	TargetFingerprint string     `json:"target_fingerprint"`    // 目标 HMAC fingerprint（不泄漏明文地址）
	Attempts          []attempt  `json:"attempts"`              // 脱敏后的尝试摘要
	RuleNotes         []ruleNote `json:"rule_notes"`            // 命中规则的说明元数据
	Limitations       []string   `json:"limitations"`           // 结论边界说明
	Advisory          *Advisory  `json:"advisory,omitempty"`    // 非权威模型建议（可为 nil）
	GeneratedAt       string     `json:"generated_at"`          // 生成时间戳
}

type attempt struct {
	Kind        string `json:"kind"`                  // 尝试类别
	Outcome     string `json:"outcome"`               // 尝试结果
	RTSPStatus  string `json:"rtsp_status,omitempty"` // RTSP 状态码（脱敏字符串）
	AuthScheme  string `json:"auth_scheme,omitempty"` // 认证方案
	ErrorClass  string `json:"error_class,omitempty"` // 错误类别
	LatencyMS   string `json:"latency_ms,omitempty"`  // 耗时（毫秒）
	RealmFinger string `json:"realm_fingerprint"`     // 认证 realm 的 HMAC 指纹
}

type ruleNote struct {
	RuleID              string   `json:"rule_id"`                         // 规则 ID
	Scope               []string `json:"scope,omitempty"`                 // 适用范围
	KnownFalsePositives []string `json:"known_false_positives,omitempty"` // 已知误报
	KnownFalseNegatives []string `json:"known_false_negatives,omitempty"` // 已知漏报
	BypassNotes         []string `json:"bypass_notes,omitempty"`          // 绕过注意
}

// Build 校验跨 artifact 引用并组装 report。advisory 存在时原样携带，
// 但绝不并入确定性部分。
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
		// 该标记在此处强制设置，而非信任调用方：每个序列化后的
		// advisory 都必须携带 non_authoritative=true（设计 §5.4）。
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
	// 确定性排序是字节稳定 report 契约的一部分：无论 evaluator
	// 记录的顺序如何，规则说明始终按规则 id 排序输出。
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

// JSON 序列化机器可读的 report。
func (r Report) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// Markdown 渲染人可读的 report。advisory 部分在视觉上单独分隔，
// 并明确标记为非权威（设计 §5.4）。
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

// limitations 说明每个 verdict 能证明什么、不能证明什么。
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

// SortRuleNotes 保持确定性排序，以保证 report 字节稳定。
func SortRuleNotes(notes []ruleNote) {
	sort.Slice(notes, func(i, j int) bool { return notes[i].RuleID < notes[j].RuleID })
}
