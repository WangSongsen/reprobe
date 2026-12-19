package artifacts

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// FinalizeOptions 携带 finalize 时附加的派生 artifact。全部可选：
// advisory 缺失不会改变确定性结果（design §5.3/§5.4）
type FinalizeOptions struct {
	Advisory   []byte // advisory-staging/advisory.json，上游已校验
	Report     []byte // report.md
	ReportJSON []byte // report.json，report.md 的机器可读孪生
	Audit      []byte // audit-manifest.json
}

// WriteCore 原子写入三个 core artifact 和 SHA-256 manifest。manifest 最后
// 写入：在此之前崩溃只会留下 incomplete 的 run，绝不会留下看似 complete
// 的 run。artifact 必须与声明的 idempotency key 和 run id 一致；不一致会
// 在写入任何内容之前被拒绝。
func (r *Run) WriteCore(task, evidence, result []byte) error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	incomplete, err := s.markerExists(r.runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
		return fmt.Errorf("%w: run %s marked incomplete", ErrIncomplete, r.runID)
	}
	tampered, err := s.markerExists(r.runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
		return fmt.Errorf("%w: run %s", ErrTampered, r.runID)
	}
	probeComplete, err := s.markerExists(r.runID, probeCompleteName)
	if err != nil {
		return err
	}
	if probeComplete {
		return fmt.Errorf("%w: run %s", ErrProbeComplete, r.runID)
	}

	// 底层解析错误通过 %w 包裹中的 %v 保留，使调用方保持
	// errors.Is(ErrInvalidInput) 的同时不丢失 artifact 被拒原因的诊断细节
	taskObj, err := domain.ParseRetestTask(task)
	if err != nil {
		return fmt.Errorf("%w: task artifact: %v", ErrInvalidInput, err)
	}
	bundle, err := domain.ParseEvidenceBundle(evidence, r.runID)
	if err != nil {
		return fmt.Errorf("%w: evidence artifact: %v", ErrInvalidInput, err)
	}
	resultObj, err := domain.ParseRetestResult(result)
	if err != nil {
		return fmt.Errorf("%w: result artifact: %v", ErrInvalidInput, err)
	}
	_, normalizedHash, err := domain.NormalizeTask(taskObj)
	if err != nil {
		return fmt.Errorf("%w: task artifact: %v", ErrInvalidInput, err)
	}
	if taskObj.TaskID != r.taskID || normalizedHash != r.normalizedTaskHash ||
		resultObj.KnowledgeVersion != r.knowledgeVersion || resultObj.RunID != r.runID {
		return fmt.Errorf("%w: artifacts do not match the run key", ErrInvalidInput)
	}
	if err := domain.ValidateResultBinding(resultObj, taskObj, bundle); err != nil {
		return fmt.Errorf("%w: cross-artifact binding", ErrInvalidInput)
	}

	dir := s.runDir(r.runID)
	coreDir := filepath.Join(dir, coreDirName)
	if err := atomicWrite(filepath.Join(coreDir, "task.json"), task); err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(coreDir, "evidence.json"), evidence); err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(coreDir, "result.json"), result); err != nil {
		return err
	}
	manifest := coreManifest{
		SchemaVersion:      "reprobe.core-manifest.v1",
		RunID:              r.runID,
		TaskID:             taskObj.TaskID,
		NormalizedTaskHash: normalizedHash,
		KnowledgeVersion:   resultObj.KnowledgeVersion,
		Files: map[string]string{
			"core/task.json":     sha256hex(task),
			"core/evidence.json": sha256hex(evidence),
			"core/result.json":   sha256hex(result),
		},
	}
	raw, err := marshalStrict(manifest)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, manifestName), raw)
}

// MarkProbeComplete 校验磁盘上的 manifest，并原子写入 probe-complete 标记，
// 该标记以 run id 与 manifest 哈希上的 HMAC fingerprint 密封。一旦存在，
// 任何路径都不得重写 core（两级 idempotent，design §11.3）
func (r *Run) MarkProbeComplete() error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	incomplete, err := s.markerExists(r.runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
		return fmt.Errorf("%w: run %s marked incomplete", ErrIncomplete, r.runID)
	}
	tampered, err := s.markerExists(r.runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
		return fmt.Errorf("%w: run %s", ErrTampered, r.runID)
	}
	probeComplete, err := s.markerExists(r.runID, probeCompleteName)
	if err != nil {
		return err
	}
	if probeComplete {
		// Idempotent：已存在的标记必须针对 key 重新校验
		if err := s.verify(r.runID); err != nil {
			if errors.Is(err, ErrTampered) {
				_ = s.writeTamperedMarker(r.runID, reasonOf(err))
			}
			return err
		}
		return nil
	}
	manifestHash, err := s.manifestHashOnDisk(r.runID)
	if err != nil {
		return err
	}
	marker := probeCompleteMarker{
		SchemaVersion:      "reprobe.probe-complete.v1",
		RunID:              r.runID,
		CoreManifestSHA256: manifestHash,
	}
	marker.Fingerprint = fingerprintMarker(s.key, r.runID, manifestHash)
	raw, err := marshalStrict(marker)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(r.runID), probeCompleteName), raw)
}

// Finalize 附加派生 artifact、重算 core 哈希并原子写入 completion.json。
// 任何完整性不一致都 fail closed 并把 run 标记为 tampered；确定性 core
// 在这里从不被修改（design §5.3）
func (r *Run) Finalize(opts FinalizeOptions) error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	incomplete, err := s.markerExists(r.runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
		return fmt.Errorf("%w: run %s marked incomplete", ErrIncomplete, r.runID)
	}
	tampered, err := s.markerExists(r.runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
		return fmt.Errorf("%w: run %s", ErrTampered, r.runID)
	}
	complete, err := s.markerExists(r.runID, completionName)
	if err != nil {
		return err
	}
	if complete {
		// Idempotent：已完成的 run 只校验，绝不重写
		if err := s.verify(r.runID); err != nil {
			if errors.Is(err, ErrTampered) {
				_ = s.writeTamperedMarker(r.runID, reasonOf(err))
			}
			return err
		}
		return nil
	}
	if err := s.verify(r.runID); err != nil {
		if errors.Is(err, ErrTampered) {
			_ = s.writeTamperedMarker(r.runID, reasonOf(err))
		}
		return err
	}
	dir := s.runDir(r.runID)
	if opts.Advisory != nil {
		if err := atomicWrite(filepath.Join(dir, stagingDirName, advisoryName), opts.Advisory); err != nil {
			return err
		}
	}
	if opts.Report != nil {
		if err := atomicWrite(filepath.Join(dir, reportName), opts.Report); err != nil {
			return err
		}
	}
	if opts.ReportJSON != nil {
		if err := atomicWrite(filepath.Join(dir, reportJSONName), opts.ReportJSON); err != nil {
			return err
		}
	}
	if opts.Audit != nil {
		if err := atomicWrite(filepath.Join(dir, auditName), opts.Audit); err != nil {
			return err
		}
	}
	manifestHash, err := s.manifestHashOnDisk(r.runID)
	if err != nil {
		return err
	}
	// 从磁盘记录 advisory 而非从参数：advisory 可能更早就已暂存，
	// 标记必须反映实际存在的内容
	advisoryPresent, err := s.markerExists(r.runID, filepath.Join(stagingDirName, advisoryName))
	if err != nil {
		return err
	}
	done := completionMarker{
		SchemaVersion:        "reprobe.completion.v1",
		RunID:                r.runID,
		CoreManifestSHA256:   manifestHash,
		FinalizedAt:          time.Now().UTC().Format(time.RFC3339Nano),
		AdvisoryPresent:      advisoryPresent,
		ReportPresent:        opts.Report != nil,
		AuditManifestPresent: opts.Audit != nil,
	}
	raw, err := marshalStrict(done)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, completionName), raw)
}
