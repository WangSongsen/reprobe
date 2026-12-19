// Package artifacts 实现 design §11 背后的原子 run 存储：core 原子写入、
// 两级 idempotent 标记与 fail closed 完整性校验。
//
// 信任模型：artifacts 树内的一切都是攻击者可影响的存储。store 只依赖
// 运行时 HMAC key（由调用方注入、从不落盘）来认证 probe-complete 标记；
// 其余一切都通过从磁盘重算 SHA-256 哈希来校验。
//
// 两级 idempotent（design §11.3）：同一 task_id + normalized_task_hash +
// knowledge_version 映射到同一个 run。probe-complete 标记之前的崩溃 run
// 从不被继续；重试创建新 run 并把旧 run 标记为 incomplete。标记之后，
// 重试只为 advisory/report/finalize 恢复同一 run，且绝不允许重新认证
// 目标。只有 completion.json 标志着可复用的业务结果。任何完整性违规都
// fail closed：run 被标记 tampered，所有自动路径拒绝它，只有带审计
// reason 的 ForceNewRun 可以继续。
package artifacts

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Key 是用于标记 fingerprint 的 32 字节运行时 HMAC key。由调用方注入；
// 从不写入 artifacts 树。零 key 在 Open 时被拒绝。
type Key [32]byte

// Action 报告调用方对 Begin 解析出的 run 必须做什么。
type Action int

const (
	// ActionProbe 表示全新 run：探测目标、写入 core 并标记
	// probe-complete（dispatcher action run_agent）
	ActionProbe Action = iota
	// ActionResume 表示已 probe-complete 的 run：只允许附加
	// advisory/report/audit 并 finalize；禁止重新认证
	// （dispatcher action resume_advisory / finalize_without_model）
	ActionResume
	// ActionReuse 表示已完成的 run：确定性结果可以直接复用
	// （dispatcher action archive_done）
	ActionReuse
)

func (a Action) String() string {
	switch a {
	case ActionProbe:
		return "probe"
	case ActionResume:
		return "resume"
	case ActionReuse:
		return "reuse"
	default:
		return fmt.Sprintf("Action(%d)", int(a))
	}
}

var (
	// ErrTampered 报告 fail closed 完整性违规。此后只有 ForceNewRun 可以
	// 继续；任何自动路径都不能清除它。
	ErrTampered = errors.New("run integrity violation: fail closed")
	// ErrIncomplete 报告从未到达 probe-complete 的 run。它从不被继续；
	// 重试会创建新 run。
	ErrIncomplete = errors.New("run incomplete")
	// ErrProbeComplete 报告在 probe-complete 标记之后试图重写 core，
	// 即被禁止的第二次认证。
	ErrProbeComplete = errors.New("run already probe-complete: re-authentication forbidden")
	// ErrInvalidInput 报告格式非法的 key、reason 或 core artifact。
	ErrInvalidInput = errors.New("invalid input")
)

var (
	identifierRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hashRe       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Store 持有 artifacts 树。可安全并发使用。
type Store struct {
	mu   sync.Mutex // 串行化进程内的并发访问
	root string     // artifacts 树根目录
	key  Key        // 运行时 HMAC 密钥（从不落盘）
}

// Open 在 root 下准备 artifacts 树（design §11.1：runs/ 与 idempotency/）。
// HMAC key 必填且从不落盘。
func Open(root string, key Key) (*Store, error) {
	if key == (Key{}) {
		return nil, fmt.Errorf("%w: zero runtime key", ErrInvalidInput)
	}
	if err := os.MkdirAll(filepath.Join(root, "runs"), 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, "idempotency"), 0o700); err != nil {
		return nil, err
	}
	return &Store{root: root, key: key}, nil
}

// Run 是单个 run 目录的句柄。零值不可用。
type Run struct {
	store              *Store // 所属 Store
	runID              string // run 唯一 ID
	taskID             string // 幂等键中的 task id
	normalizedTaskHash string // 幂等键中的规范化 task 哈希
	knowledgeVersion   string // 幂等键中的知识包版本
}

// ID 返回 run id。run 内的每个 artifact 都引用它。
func (r *Run) ID() string { return r.runID }

func (s *Store) runDir(runID string) string {
	return filepath.Join(s.root, "runs", runID)
}

func (s *Store) indexPathFor(taskID, hash, version string) string {
	sum := sha256Sum([]byte(taskID + "\x00" + hash + "\x00" + version))
	return filepath.Join(s.root, "idempotency", sum+".json")
}

// markerExists 报告指定名称的标记文件是否存在。只有 os.IsNotExist 被吞掉：
// 任何其他 stat 错误（权限、I/O、run 路径不是目录）都会返回，让调用方
// fail closed，而不是把不可读的 run 静默当作无标记并继续重写它。
func (s *Store) markerExists(runID, name string) (bool, error) {
	_, err := os.Stat(filepath.Join(s.runDir(runID), name))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

func (s *Store) runDirExists(runID string) bool {
	info, err := os.Stat(s.runDir(runID))
	return err == nil && info.IsDir()
}

func validKey(taskID, normalizedTaskHash, knowledgeVersion string) bool {
	return identifierRe.MatchString(taskID) && hashRe.MatchString(normalizedTaskHash) &&
		identifierRe.MatchString(knowledgeVersion)
}

func validReason(reason string) bool {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 256 {
		return false
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func newRunID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return "run-" + hex.EncodeToString(buf), nil
}

func canonicalTime(s string) string {
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	out := v.UTC().Format(time.RFC3339Nano)
	if out != s {
		return ""
	}
	return out
}
