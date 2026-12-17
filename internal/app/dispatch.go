// Package app wires the deterministic use cases to the outside world:
// filesystem roots, the runtime HMAC key and CLI flags. It keeps command
// shells thin and never touches the target network.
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

// DispatchConfig carries the CLI-resolved inputs for one dispatch round.
type DispatchConfig struct {
	TasksDir       string
	ArtifactsRoot  string
	KnowledgeRules string
	Key            artifacts.Key
}

// DispatchNext runs the deterministic scheduler cell once and returns its
// decision. It never calls a model provider and never contacts the target.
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
