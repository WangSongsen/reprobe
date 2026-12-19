// Package app 将确定性的用例接入外部世界：文件系统根目录、
// 运行时 HMAC 密钥与 CLI 标志。它让命令壳层保持轻薄，且绝不接触
// 目标网络。
package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/dispatcher"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

// DispatchConfig 携带单轮 dispatch 所需的、由 CLI 解析出的输入。
type DispatchConfig struct {
	TasksDir       string        // task 状态目录
	ArtifactsRoot  string        // artifacts 树根目录
	KnowledgeRules string        // 知识规则包文件路径
	Key            artifacts.Key // 运行时 HMAC 密钥
}

// DispatchNext 运行一次确定性的 scheduler cell 并返回其决策。
// 它绝不调用模型提供方，也绝不接触目标。
func DispatchNext(ctx context.Context, cfg DispatchConfig) (dispatcher.Decision, error) {
	raw, err := os.ReadFile(cfg.KnowledgeRules)
	if err != nil {
		return dispatcher.Decision{}, fmt.Errorf("read knowledge rules: %w", err)
	}
	rules, err := evaluator.LoadRuleSet(raw)
	if err != nil {
		return dispatcher.Decision{}, fmt.Errorf("load knowledge rules: %w", err)
	}
	store, err := artifacts.Open(cfg.ArtifactsRoot, cfg.Key)
	if err != nil {
		return dispatcher.Decision{}, fmt.Errorf("open artifact store: %w", err)
	}
	d, err := dispatcher.New(dispatcher.Config{
		TasksDir:         cfg.TasksDir,
		StateDir:         filepath.Join(cfg.ArtifactsRoot, "state"),
		Store:            store,
		KnowledgeVersion: rules.KnowledgeVersion(),
	})
	if err != nil {
		return dispatcher.Decision{}, fmt.Errorf("create dispatcher: %w", err)
	}
	return d.Next(ctx)
}
