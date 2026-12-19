package artifacts

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// PeekState 是按 idempotency key 解析出的 run 的只读观察结果。dispatcher
// 用它来路由已 claim 的 task，而从不创建或修改 run。
type PeekState int

const (
	// PeekNone：该 key 尚无 run
	PeekNone PeekState = iota
	// PeekPending：run 存在但从未到达 probe-complete。重试必须创建新 run
	// （NFR-007）；没有可复用的内容
	PeekPending
	// PeekProbeComplete：probe 已完成且标记校验通过。
	// 可恢复 advisory/report/finalize；禁止重新认证
	PeekProbeComplete
	// PeekCompleted：completion 校验通过；结果可复用
	PeekCompleted
)

// Peek 无副作用地报告某 idempotency key 的 run 状态。index 缺失时报告
// PeekNone 且 run id 为空；run 被篡改时报告 ErrTampered，使调用方
// fail closed。
func (s *Store) Peek(taskID, normalizedTaskHash, knowledgeVersion string) (PeekState, string, error) {
	if !validKey(taskID, normalizedTaskHash, knowledgeVersion) {
		return 0, "", fmt.Errorf("%w: malformed idempotency key", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	index, err := s.readIndex(s.indexPathFor(taskID, normalizedTaskHash, knowledgeVersion))
	if errors.Is(err, os.ErrNotExist) {
		return PeekNone, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	runID := index.CurrentRunID
	if !s.runDirExists(runID) {
		// 创建者在写 index 与创建 run 目录之间崩溃；Begin 会修复该窗口。
		// 从 dispatcher 的角度看，probe 从未开始
		return PeekPending, "", nil
	}
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return 0, "", err
	}
	if tampered {
		return 0, "", fmt.Errorf("%w: run %s", ErrTampered, runID)
	}
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return 0, "", err
	}
	if incomplete {
		return PeekPending, "", nil
	}
	switch err := s.verify(runID); {
	case err == nil:
		complete, err := s.markerExists(runID, completionName)
		if err != nil {
			return 0, "", err
		}
		if complete {
			return PeekCompleted, runID, nil
		}
		return PeekProbeComplete, runID, nil
	case errors.Is(err, ErrIncomplete):
		return PeekPending, runID, nil
	case errors.Is(err, ErrTampered):
		return 0, "", fmt.Errorf("%w: run %s", ErrTampered, runID)
	default:
		return 0, "", err
	}
}

// HasAdvisory 报告该 run 是否已暂存经过校验的 advisory。
// 缺少暂存不是错误：模型可能稍后产出它
func (s *Store) HasAdvisory(runID string) (bool, error) {
	if !domain.ValidIdentifier(runID) {
		return false, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := os.Stat(filepath.Join(s.runDir(runID), stagingDirName, advisoryName))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// maxAdvisoryBytes 限制暂存 advisory 负载的大小
const maxAdvisoryBytes = 64 << 10

// StageAdvisory 将 LLM 产出的 advisory 原子写入 advisory-staging/。
// 仅在 probe-complete 与 completion 之间合法；负载必须是大小限制内的合法
// JSON。schema 校验留给应用层。
func (r *Run) StageAdvisory(raw []byte) error {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(raw) > maxAdvisoryBytes || !json.Valid(raw) {
		return fmt.Errorf("%w: advisory payload", ErrInvalidInput)
	}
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
		return fmt.Errorf("%w: run %s already completed", ErrProbeComplete, r.runID)
	}
	if err := s.verify(r.runID); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(r.runID), stagingDirName, advisoryName), raw)
}
