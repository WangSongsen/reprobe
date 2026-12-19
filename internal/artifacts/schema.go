package artifacts

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 磁盘上的 artifact 文件名（design §11.1）
const (
	coreDirName       = "core"
	stagingDirName    = "advisory-staging"
	manifestName      = "core-manifest.json"
	probeCompleteName = "probe-complete.json"
	completionName    = "completion.json"
	incompleteName    = "incomplete.json"
	tamperedName      = "tampered.json"
	forceName         = "force.json"
	advisoryName      = "advisory.json"
	reportName        = "report.md"
	reportJSONName    = "report.json"
	auditName         = "audit-manifest.json"
)

// 记录在 tampered.json 中的篡改原因。保持稳定：它们是磁盘审计轨迹的一部分
const (
	tamperManifestMismatch   = "core_manifest_mismatch"
	tamperManifestSchema     = "manifest_schema_invalid"
	tamperMarkerMissing      = "probe_complete_missing_with_completion"
	tamperMarkerSchema       = "marker_schema_or_fingerprint_invalid"
	tamperCompletionMismatch = "completion_mismatch"
	tamperUnknownFile        = "unknown_file_in_run_dir"
	tamperCoreDirMissing     = "core_dir_missing"
	tamperStagingDirMissing  = "advisory_staging_dir_missing"
	// core manifest 在 probe-complete 标记之下消失：probe 已到达标记，
	// 因此 manifest 撕裂属于篡改而非崩溃
	tamperCoreManifestMissing = "core_manifest_missing_with_probe_complete"
)

type coreManifest struct {
	SchemaVersion      string            `json:"schema_version"`       // manifest schema 版本（"reprobe.core-manifest.v1"）
	RunID              string            `json:"run_id"`               // 关联 run id
	TaskID             string            `json:"task_id"`              // 幂等键中的 task id
	NormalizedTaskHash string            `json:"normalized_task_hash"` // 幂等键中的规范化 task 哈希
	KnowledgeVersion   string            `json:"knowledge_version"`    // 幂等键中的知识包版本
	Files              map[string]string `json:"files"`                // core artifact 名 → SHA-256 哈希映射（sha256:<hex>）
}

func (m coreManifest) valid(runID string) bool {
	if m.SchemaVersion != "reprobe.core-manifest.v1" || m.RunID != runID ||
		!identifierRe.MatchString(m.TaskID) || !hashRe.MatchString(m.NormalizedTaskHash) ||
		!identifierRe.MatchString(m.KnowledgeVersion) || len(m.Files) != 3 {
		return false
	}
	for _, name := range []string{"core/task.json", "core/evidence.json", "core/result.json"} {
		if !hashRe.MatchString(m.Files[name]) {
			return false
		}
	}
	return true
}

type probeCompleteMarker struct {
	SchemaVersion      string `json:"schema_version"`       // 标记 schema 版本（"reprobe.probe-complete.v1"）
	RunID              string `json:"run_id"`               // 关联 run id
	CoreManifestSHA256 string `json:"core_manifest_sha256"` // 密封时刻 core manifest 的 SHA-256 哈希
	Fingerprint        string `json:"fingerprint"`          // run id 与 manifest 哈希上的 HMAC fingerprint
}

func (m probeCompleteMarker) valid(runID, manifestHash string, key Key) bool {
	want := fingerprintMarker(key, runID, manifestHash)
	return m.SchemaVersion == "reprobe.probe-complete.v1" && m.RunID == runID &&
		m.CoreManifestSHA256 == manifestHash &&
		len(m.Fingerprint) == len(want) && subtle.ConstantTimeCompare([]byte(m.Fingerprint), []byte(want)) == 1
}

type completionMarker struct {
	SchemaVersion        string `json:"schema_version"`         // 标记 schema 版本（"reprobe.completion.v1"）
	RunID                string `json:"run_id"`                 // 关联 run id
	CoreManifestSHA256   string `json:"core_manifest_sha256"`   // finalize 时刻 core manifest 的 SHA-256 哈希
	FinalizedAt          string `json:"finalized_at"`           // finalize 时间戳
	AdvisoryPresent      bool   `json:"advisory_present"`       // 磁盘上是否存在 advisory
	ReportPresent        bool   `json:"report_present"`         // 磁盘上是否存在 report.md
	AuditManifestPresent bool   `json:"audit_manifest_present"` // 磁盘上是否存在 audit manifest
}

func (m completionMarker) valid(runID, manifestHash, dir string) bool {
	return m.SchemaVersion == "reprobe.completion.v1" && m.RunID == runID &&
		m.CoreManifestSHA256 == manifestHash && canonicalTime(m.FinalizedAt) != "" &&
		fileExists(filepath.Join(dir, stagingDirName, advisoryName)) == m.AdvisoryPresent &&
		fileExists(filepath.Join(dir, reportName)) == m.ReportPresent &&
		fileExists(filepath.Join(dir, auditName)) == m.AuditManifestPresent
}

type incompleteMarker struct {
	SchemaVersion string `json:"schema_version"` // 标记 schema 版本（"reprobe.incomplete.v1"）
	RunID         string `json:"run_id"`         // 关联 run id
	MarkedAt      string `json:"marked_at"`      // 标记时间戳
}

type tamperedMarker struct {
	SchemaVersion string `json:"schema_version"` // 标记 schema 版本（"reprobe.tampered.v1"）
	RunID         string `json:"run_id"`         // 关联 run id
	DetectedAt    string `json:"detected_at"`    // 检测时间戳
	Reason        string `json:"reason"`         // 稳定的篡改 reason code（磁盘审计轨迹的一部分）
}

type forceRecord struct {
	SchemaVersion   string `json:"schema_version"`    // force 记录 schema 版本（"reprobe.force.v1"）
	RunID           string `json:"run_id"`            // 新 run id
	SupersededRunID string `json:"superseded_run_id"` // 被取代的 run id（该 key 首建时为空）
	Reason          string `json:"reason"`            // 强制新 run 的审计原因
	ForcedAt        string `json:"forced_at"`         // 强制时间戳
}

type idempotencyIndex struct {
	SchemaVersion      string   `json:"schema_version"`       // index schema 版本（"reprobe.idempotency.v1"）
	TaskID             string   `json:"task_id"`              // 幂等键中的 task id
	NormalizedTaskHash string   `json:"normalized_task_hash"` // 幂等键中的规范化 task 哈希
	KnowledgeVersion   string   `json:"knowledge_version"`    // 幂等键中的知识包版本
	Runs               []string `json:"runs"`                 // 该 key 的全部 run id 历史（含被取代的）
	CurrentRunID       string   `json:"current_run_id"`       // 当前活跃的 run id
}

func (i idempotencyIndex) valid() bool {
	if i.SchemaVersion != "reprobe.idempotency.v1" || !identifierRe.MatchString(i.TaskID) ||
		!hashRe.MatchString(i.NormalizedTaskHash) || !identifierRe.MatchString(i.KnowledgeVersion) ||
		len(i.Runs) == 0 || !identifierRe.MatchString(i.CurrentRunID) {
		return false
	}
	seen := make(map[string]bool, len(i.Runs))
	current := false
	for _, id := range i.Runs {
		if !identifierRe.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
		current = current || id == i.CurrentRunID
	}
	return current
}

// fingerprintMarker 用运行时 key 认证 probe-complete 标记。它绑定 run id：
// 标记绝不能在 run 之间复制
func fingerprintMarker(key Key, runID, manifestHash string) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("probe-complete:" + runID + ":" + manifestHash))
	return fmt.Sprintf("hmac-sha256:%x", mac.Sum(nil))
}

func sha256Sum(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sha256hex(raw []byte) string {
	return "sha256:" + sha256Sum(raw)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// allowedRunRoot 是完整的 run 目录白名单（design §11.1）。
// 出现任何其他内容都是完整性违规
var allowedRunRoot = map[string]bool{
	coreDirName:       true,
	stagingDirName:    true,
	manifestName:      true,
	probeCompleteName: true,
	completionName:    true,
	incompleteName:    true,
	tamperedName:      true,
	forceName:         true,
	reportName:        true,
	reportJSONName:    true,
	auditName:         true,
}

// checkDirEntries 强制执行 run 目录白名单。撕裂写入产生的临时文件被忽略；
// 文件位置上出现目录或反之则不会被放过
func (s *Store) checkDirEntries(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, tmpPrefix) {
			continue
		}
		wantDir := name == coreDirName || name == stagingDirName
		if !allowedRunRoot[name] || entry.IsDir() != wantDir {
			return verifyErr(ErrTampered, tamperUnknownFile)
		}
	}
	stagingEntries, err := os.ReadDir(filepath.Join(dir, stagingDirName))
	if errors.Is(err, os.ErrNotExist) {
		// run 目录存在但其 staging 子目录消失：run 到达 probe-complete 时
		// staging 目录已创建，因此缺失属于删除，与字节翻转同属一类篡改
		// （NFR-010）
		return verifyErr(ErrTampered, tamperStagingDirMissing)
	}
	if err != nil {
		return err
	}
	for _, entry := range stagingEntries {
		if strings.HasPrefix(entry.Name(), tmpPrefix) {
			continue
		}
		if entry.IsDir() || entry.Name() != advisoryName {
			return verifyErr(ErrTampered, tamperUnknownFile)
		}
	}
	return nil
}

// integrityError 携带 fail closed 类别与稳定的篡改 reason，使调用方能在
// 返回之前持久化审计轨迹
type integrityError struct {
	kind   error  // fail closed 类别（ErrIncomplete 或 ErrTampered）
	reason string // 稳定的篡改 reason code
}

func (e *integrityError) Error() string {
	if e.kind == ErrIncomplete {
		return "run incomplete: no valid probe-complete marker"
	}
	return "run integrity violation: " + e.reason
}

func (e *integrityError) Unwrap() error { return e.kind }

func verifyErr(kind error, reason string) error {
	return &integrityError{kind: kind, reason: reason}
}

func reasonOf(err error) string {
	var ie *integrityError
	if errors.As(err, &ie) && ie.reason != "" {
		return ie.reason
	}
	return "integrity_check_failed"
}
