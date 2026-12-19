// Package app 将确定性的用例接入外部世界：文件系统根目录、
// 运行时 HMAC 密钥与 CLI 标志。它让命令壳层保持轻薄，且绝不接触
// 目标网络。
package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/dispatcher"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

// Env 汇总所有用例共享的、由 CLI 解析出的输入。
type Env struct {
	TasksDir         string        // task 状态目录（inbox/processing/done/failed）
	ArtifactsRoot    string        // artifacts 树根目录
	KnowledgeRules   string        // 知识规则包文件路径
	Key              artifacts.Key // 运行时 HMAC 密钥（从不落盘）
	EvaluatorVersion string        // 评估器版本（写入 result 与 report）
}

// Rules 加载并校验机器可读的知识包。
func (e Env) Rules() (*evaluator.RuleSet, error) {
	raw, err := os.ReadFile(e.KnowledgeRules)
	if err != nil {
		return nil, fmt.Errorf("read knowledge rules: %w", err)
	}
	rules, err := evaluator.LoadRuleSet(raw)
	if err != nil {
		return nil, fmt.Errorf("load knowledge rules: %w", err)
	}
	return rules, nil
}

// Store 使用运行时 HMAC 密钥打开 artifact 存储。
func (e Env) Store() (*artifacts.Store, error) {
	store, err := artifacts.Open(e.ArtifactsRoot, e.Key)
	if err != nil {
		return nil, fmt.Errorf("open artifact store: %w", err)
	}
	return store, nil
}

// Dispatcher 在同一份状态之上打开确定性的 scheduler cell。
func (e Env) Dispatcher(store *artifacts.Store, version string) (*dispatcher.Dispatcher, error) {
	return dispatcher.New(dispatcher.Config{
		TasksDir:         e.TasksDir,
		StateDir:         filepath.Join(e.ArtifactsRoot, "state"),
		Store:            store,
		KnowledgeVersion: version,
	})
}

// MoveTaskToFailed 在 pre-probe 失败后将已 claim 的 task 归档，
// 且只能在当前进程持有 probe lease 期间调用。
func (e Env) MoveTaskToFailed(handle string) error {
	src := filepath.Join(e.TasksDir, "processing", handle+".json")
	dst := filepath.Join(e.TasksDir, "failed", handle+".json")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create failed dir: %w", err)
	}
	if err := os.Rename(src, dst); err != nil {
		return fmt.Errorf("archive task %s: %w", handle, err)
	}
	return nil
}

// failureRecord 是脱敏后的失败 artifact（设计 §11.1）。它绝不
// 回显 task 内容、RPC 错误文本或目标数据。
type failureRecord struct {
	SchemaVersion string `json:"schema_version"`    // failure schema 版本（"reprobe.failure.v1"）
	FailureID     string `json:"failure_id"`        // 失败记录唯一 ID
	TaskID        string `json:"task_id,omitempty"` // 关联 task id（可选）
	RunID         string `json:"run_id,omitempty"`  // 关联 run id（可选）
	ErrorClass    string `json:"error_class"`       // 脱敏的失败类别
	At            string `json:"at"`                // 失败时间戳
}

// WriteFailureArtifact 将脱敏后的失败记录持久化到
// artifacts/failures/<id>/failure.json。
func (e Env) WriteFailureArtifact(taskID, runID, errorClass, at string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := "fail-" + hex.EncodeToString(buf)
	rec := failureRecord{
		SchemaVersion: "reprobe.failure.v1",
		FailureID:     id,
		TaskID:        taskID,
		RunID:         runID,
		ErrorClass:    errorClass,
		At:            at,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(e.ArtifactsRoot, "failures", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create failure dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "failure-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create failure record: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return "", fmt.Errorf("write failure record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close failure record: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, "failure.json")); err != nil {
		return "", fmt.Errorf("commit failure record: %w", err)
	}
	return id, nil
}
