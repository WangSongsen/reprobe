package artifacts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// Core 返回三个规范 core artifact。只有在 probe-complete 标记校验通过后
// 才允许读取：probe 之前的字节绝不能离开 store（design §11.3）
func (s *Store) Core(runID string) (task, evidence, result []byte, err error) {
	if !domain.ValidIdentifier(runID) {
		return nil, nil, nil, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verify(runID); err != nil {
		return nil, nil, nil, err
	}
	dir := s.runDir(runID)
	// 用固定顺序的 slice 而非 map：读取始终按 task → evidence → result 的
	// 规范顺序执行，遍历不会随机化
	for _, entry := range []struct {
		name string  // core 内的文件名
		dst  *[]byte // 接收字节的目标切片
	}{
		{"task.json", &task},
		{"evidence.json", &evidence},
		{"result.json", &result},
	} {
		raw, err := os.ReadFile(filepath.Join(dir, coreDirName, entry.name))
		if err != nil {
			return nil, nil, nil, err
		}
		*entry.dst = raw
	}
	return task, evidence, result, nil
}

// TaskID 返回 run 的 core manifest 中记录的 task id。manifest 只有在 run
// 校验通过后才可信（Store.Verify 重算 core 并检查标记 HMAC），因此调用方
// 必须先校验，并把与自身预期不一致视为完整性违规——这正是 dispatcher
// 把 probe lease 持有者与 run 交叉核对的方式。
func (s *Store) TaskID(runID string) (string, error) {
	if !domain.ValidIdentifier(runID) {
		return "", fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	manifest, _, err := s.readManifest(runID)
	if err != nil {
		return "", err
	}
	return manifest.TaskID, nil
}

// Advisory 返回已暂存的 advisory 字节；未暂存 advisory 时返回 (nil, nil)。
// 任何其他 stat 错误都 fail closed。
func (s *Store) Advisory(runID string) ([]byte, error) {
	if !domain.ValidIdentifier(runID) {
		return nil, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.runDir(runID), stagingDirName, advisoryName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}
