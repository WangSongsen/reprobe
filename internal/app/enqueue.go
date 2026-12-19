package app

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// RunEnqueue 严格校验 task 并以原子方式将其收进 inbox（设计 §11.2.1）。
// dispatcher 在出队时会重新校验，因此绕过校验的文件绝不可能到达模型。
func RunEnqueue(env Env, raw []byte) (string, error) {
	task, err := domain.ParseRetestTask(raw)
	if err != nil {
		return "", fmt.Errorf("task schema: %w", err)
	}
	if _, _, err := domain.NormalizeTask(task); err != nil {
		return "", err
	}
	dir := filepath.Join(env.TasksDir, "inbox")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create inbox: %w", err)
	}
	path := filepath.Join(dir, task.TaskID+".json")
	// O_EXCL 保证每个 task id 只能被接收一次；重复是调用方的 bug。
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", fmt.Errorf("enqueue %s: %w", task.TaskID, err)
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(path)
		return "", fmt.Errorf("write task %s: %w", task.TaskID, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", fmt.Errorf("commit task %s: %w", task.TaskID, err)
	}
	return task.TaskID, nil
}
