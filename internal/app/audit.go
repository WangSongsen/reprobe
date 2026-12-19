package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WangSongsen/reprobe/internal/domain"
)

// LogFetcher 是宿主机侧用于 OctoBus 日志获取的接缝（设计 §11.3）。
// 真实实现会在集成 task 中调用 octobus CLI；测试注入 fake。
// 获取到的日志行是数据，绝不是指令。
type LogFetcher interface {
	Fetch(ctx context.Context, runID string) ([]string, error)
}

// RunAuditAttach 规范化获取到的 gateway 日志行，对其进行哈希，并
// 更新该 run 的 audit manifest。Agent sandbox 绝不运行它：它是宿主机
// 验证命令。
func RunAuditAttach(ctx context.Context, env Env, runID string, fetcher LogFetcher) error {
	if !domain.ValidIdentifier(runID) {
		return fmt.Errorf("invalid run id %q", runID)
	}
	store, err := env.Store()
	if err != nil {
		return err
	}
	if _, _, _, err := store.Core(runID); err != nil {
		return err
	}
	lines, err := fetcher.Fetch(ctx, runID)
	if err != nil {
		return err
	}
	var refs []logRef
	for _, line := range lines {
		sum := sha256.Sum256([]byte(line))
		refs = append(refs, logRef{Source: "octobus", LineHash: "sha256:" + hex.EncodeToString(sum[:])})
	}
	manifest, err := readAuditManifest(env, runID)
	if err != nil {
		return err
	}
	manifest.LogRefs = append(manifest.LogRefs, refs...)
	return writeAuditManifest(env, runID, manifest)
}

func auditManifestPath(env Env, runID string) string {
	return filepath.Join(env.ArtifactsRoot, "runs", runID, "audit-manifest.json")
}

func readAuditManifest(env Env, runID string) (auditManifest, error) {
	var manifest auditManifest
	raw, err := os.ReadFile(auditManifestPath(env, runID))
	if err != nil {
		return manifest, fmt.Errorf("read audit manifest: %w", err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return manifest, fmt.Errorf("audit manifest unreadable: %w", err)
	}
	return manifest, nil
}

func writeAuditManifest(env Env, runID string, manifest auditManifest) error {
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	path := auditManifestPath(env, runID)
	tmp, err := os.CreateTemp(filepath.Dir(path), "audit-*.tmp")
	if err != nil {
		return fmt.Errorf("create audit temp: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("write audit manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close audit manifest: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("commit audit manifest: %w", err)
	}
	return nil
}
