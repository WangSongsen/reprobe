package app

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// RunEnqueue strictly validates a task and atomically admits it into the
// inbox (design §11.2.1). The dispatcher re-validates on the way out, so a
// bypass file can never reach a model.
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
	// O_EXCL admits each task id exactly once; a duplicate is a caller bug.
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
