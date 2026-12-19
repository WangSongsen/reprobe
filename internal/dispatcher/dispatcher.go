// Package dispatcher 实现设计 §11.2：一个确定性的、
// 无模型的 scheduler cell，在任何 LLM 介入之前挑选工作。
// 它拥有 task 状态目录 (inbox/processing/done/failed)、
// 唯一的 active-probe lease，以及从 task 到 run 状态的
// 映射。
//
// 信任模型：dispatcher 永不解析凭据、永不接触目标网络、
// 永不调用模型供应商。它发出的每个 decision 都可由磁盘上的
// 文件推导；因此 JSON 载荷从不携带目标地址或凭据引用。
package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/domain"
)

// Action 是 scheduler cell 向下游传递的确定性指令。
type Action string

const (
	// ActionNoop 表示没有可运行的内容，且不允许调用任何模型。
	ActionNoop Action = "noop"
	// ActionRunAgent 表示需要一次新的 probe：启动 Agent。
	ActionRunAgent Action = "run_agent"
	// ActionResumeAdvisory 表示 probe 已完成，模型必须为现有 run
	// 生成或修复 advisory。
	ActionResumeAdvisory Action = "resume_advisory"
	// ActionFinalizeWithoutModel 表示 finalize 可以在没有任何模型调用
	// 的情况下进行（一份有效的 advisory 已就位）。
	ActionFinalizeWithoutModel Action = "finalize_without_model"
	// ActionArchiveDone 表示一个已完成的 task 被移入 done；无需模型调用，
	// 但该 run 可复用。
	ActionArchiveDone Action = "archive_done"
	// ActionBusy 表示唯一的 active-probe lease 被持有（或卡在需要人工恢复的
	// 窗口期），且不允许 claim 任何内容。
	ActionBusy Action = "busy"
	// ActionFailed 表示观察到完整性或策略违规，任何自动路径都不得继续
	// （fail closed）。
	ActionFailed Action = "failed"
)

// Decision 是 scheduler cell 的输出。它有意不包含任何目标数据：
// 只有不透明的 task handle、run id 和机器可校验的 code。
type Decision struct {
	Action     Action `json:"action"`                // 确定性指令
	TaskHandle string `json:"task_handle,omitempty"` // 不透明的 task handle（即通过校验的 task id）
	RunID      string `json:"run_id,omitempty"`      // 关联的 run id
	ReasonCode string `json:"reason_code,omitempty"` // 需要 reason code 的 decision 所携带的原因码
	ErrorClass string `json:"error_class,omitempty"` // 展示给运维的脱敏 error class
}

// 需要 reason code 的 decision 所用的 reason code。
const (
	reasonNoWork             = "no_work"
	reasonProbeInFlight      = "probe_in_flight"
	reasonLeaseOwnerless     = "lease_ownerless"
	reasonLeaseOwnerMismatch = "lease_owner_mismatch"
	reasonLeaseIntegrity     = "lease_integrity"
	reasonRunTampered        = "run_tampered"
)

// 展示给运维的 error class，绝不暴露原始内容。
const (
	errClassLeaseOwnerless = "lease_ownerless"
	errClassLeaseIntegrity = "lease_integrity"
	errClassRunTampered    = "run_tampered"
	errClassTaskInvalid    = "invalid_task"
)

// Config 将 dispatcher 连接到它管理的磁盘位置。
type Config struct {
	TasksDir         string // 包含 inbox/、processing/、done/、failed/
	StateDir         string // 包含 probe-lease.json 和 lease-events.ndjson
	Store            *artifacts.Store
	KnowledgeVersion string
}

// Dispatcher 是一个确定性的 scheduler cell。它可安全并发使用：
// 文件系统 lease 将竞争性的 claim 线性化。
type Dispatcher struct {
	cfg Config // 构造时校验过的配置
}

// New 校验配置并准备状态目录。
func New(cfg Config) (*Dispatcher, error) {
	if cfg.TasksDir == "" || cfg.StateDir == "" || cfg.Store == nil || cfg.KnowledgeVersion == "" {
		return nil, errors.New("dispatcher: missing config")
	}
	for _, d := range []string{"inbox", "processing", "done", "failed"} {
		if err := os.MkdirAll(filepath.Join(cfg.TasksDir, d), 0o755); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	return &Dispatcher{cfg: cfg}, nil
}

// Next 为每一轮调度产出恰好一个 decision。顺序由设计 §11.2 固定：
// 先 reconcile lease，再服务已 claim 的 task，
// 最后 claim 最老的 inbox task。
func (d *Dispatcher) Next(ctx context.Context) (Decision, error) {
	rec, err := d.ReconcileLease(ctx)
	if err != nil {
		return Decision{Action: ActionBusy, ReasonCode: reasonLeaseIntegrity, ErrorClass: errClassLeaseIntegrity}, nil
	}
	if rec.LeaseExists && !rec.Reclaimed {
		code, class := reasonProbeInFlight, ""
		if rec.LeaseInvalid {
			code, class = reasonLeaseIntegrity, errClassLeaseIntegrity
		} else if rec.Ownerless {
			code, class = reasonLeaseOwnerless, errClassLeaseOwnerless
		} else if rec.OwnerMismatch {
			code, class = reasonLeaseOwnerMismatch, errClassLeaseIntegrity
		}
		return Decision{Action: ActionBusy, ReasonCode: code, ErrorClass: class}, nil
	}

	// 优先服务已 claim 但未归档的 task：先完成它们的生命周期，
	// 再 claim 新的 probe。
	processed, err := d.processingTasks()
	if err != nil {
		return Decision{}, err
	}
	archived := ""
	for _, t := range processed {
		taskID, _, runID, state, err := d.resolveRun(t)
		if err != nil {
			if errors.Is(err, artifacts.ErrTampered) {
				return Decision{Action: ActionFailed, TaskHandle: t.handle, ReasonCode: reasonRunTampered, ErrorClass: errClassRunTampered}, nil
			}
			return Decision{}, err
		}
		switch state {
		case artifacts.PeekCompleted:
			if err := moveTask(d.cfg.TasksDir, "processing", t.name, "done", t.name); err != nil {
				return Decision{}, err
			}
			archived = taskID
		case artifacts.PeekProbeComplete:
			present, err := d.cfg.Store.HasAdvisory(runID)
			if err != nil {
				return Decision{}, err
			}
			if present {
				return Decision{Action: ActionFinalizeWithoutModel, TaskHandle: taskID, RunID: runID}, nil
			}
			return Decision{Action: ActionResumeAdvisory, TaskHandle: taskID, RunID: runID}, nil
		default:
			// 该 task 已被 claim 但 probe 从未完成：重试语义会创建新的
			// run（NFR-007）。task 已在 processing 中，因此只需获取 lease。
			return d.claimTask(t, true), nil
		}
	}
	if archived != "" {
		return Decision{Action: ActionArchiveDone, TaskHandle: archived}, nil
	}

	// 没有已 claim 的 task 需要服务：挑选最老的 inbox task。
	tasks, err := d.inboxTasks()
	if err != nil {
		return Decision{}, err
	}
	if len(tasks) == 0 {
		return Decision{Action: ActionNoop, ReasonCode: reasonNoWork}, nil
	}
	return d.claimInboxTask(tasks[0])
}

// claimInboxTask 在 claim 一个 inbox task 之前先解析幂等键
// （设计 §11.2.4/§11.2.5）：run 已完成的重新入队 task 会被归档复用，
// 不产生任何模型调用；probe-complete 的 run 则恢复其 advisory，
// 而不是重新认证目标。只有没有可复用 run 状态的键才允许启动
// 新的 probe。
func (d *Dispatcher) claimInboxTask(t taskEntry) (Decision, error) {
	taskID, _, runID, state, err := d.resolveRunIn("inbox", t)
	if err != nil {
		if errors.Is(err, artifacts.ErrTampered) {
			return Decision{Action: ActionFailed, TaskHandle: t.handle, ReasonCode: reasonRunTampered, ErrorClass: errClassRunTampered}, nil
		}
		return Decision{}, err
	}
	switch state {
	case artifacts.PeekCompleted:
		// 已完成的 run 通过验证：归档重新入队的 task
		// 并复用结果。不需要 lease、不需要模型、不接触目标。
		// inbox 中的文件名是任意的，因此归档会将其规范化为
		// {handle}.json —— 与 claim 路径对 processing/ 强制的
		// 不变量一致。
		if err := moveTask(d.cfg.TasksDir, "inbox", t.name, "done", t.handle+".json"); err != nil {
			return Decision{}, err
		}
		return Decision{Action: ActionArchiveDone, TaskHandle: taskID}, nil
	case artifacts.PeekProbeComplete:
		// probe 已完成但 finalize 从未运行：以其规范名称 claim 该 task，
		// 让下一轮从 processing 中服务它，并恢复 advisory。
		// 不需要新的 lease —— 此 decision 不可能启动任何 probe
		// （设计 §11.2.5）。
		if err := moveTask(d.cfg.TasksDir, "inbox", t.name, "processing", t.handle+".json"); err != nil {
			return Decision{}, err
		}
		present, err := d.cfg.Store.HasAdvisory(runID)
		if err != nil {
			return Decision{}, err
		}
		if present {
			return Decision{Action: ActionFinalizeWithoutModel, TaskHandle: taskID, RunID: runID}, nil
		}
		return Decision{Action: ActionResumeAdvisory, TaskHandle: taskID, RunID: runID}, nil
	default:
		// 没有可复用的 run 状态：确实需要一次新的 probe。
		// claim 路径会获取 lease 并把文件从 inbox 移入 processing。
		return d.claimTask(t, false), nil
	}
}

// claimTask 获取 lease，对于 inbox task 则以其规范 handle 名称
// 把文件从 inbox 移入 processing（设计 §11.2.2）。
func (d *Dispatcher) claimTask(t taskEntry, alreadyClaimed bool) Decision {
	if err := d.acquireLease(t.handle); err != nil {
		if errors.Is(err, os.ErrExist) {
			return Decision{Action: ActionBusy, ReasonCode: reasonProbeInFlight}
		}
		return Decision{Action: ActionFailed, ReasonCode: reasonLeaseIntegrity, ErrorClass: errClassLeaseIntegrity}
	}
	if !alreadyClaimed {
		if err := moveTask(d.cfg.TasksDir, "inbox", t.name, "processing", t.handle+".json"); err != nil {
			_ = d.ReleaseLease()
			return Decision{Action: ActionFailed, ReasonCode: reasonLeaseIntegrity, ErrorClass: errClassLeaseIntegrity}
		}
	}
	return Decision{Action: ActionRunAgent, TaskHandle: t.handle}
}

type taskEntry struct {
	name    string    // 状态目录内的文件名
	handle  string    // 不透明的 task handle（即通过校验的 task id）
	created time.Time // task 创建时间（FIFO 排序依据）
	taskID  string    // 与 handle 相同的 task id，仅用于创建时间相同时的 tie-break
}

// inboxTasks 扫描并校验 inbox，隔离绕过流程的文件。
func (d *Dispatcher) inboxTasks() ([]taskEntry, error) {
	return d.validatedTasks("inbox")
}

// processingTasks 扫描并校验 processing 目录。在 claim 之后变得无效的 task
// 会被隔离：它绝不能到达模型。
func (d *Dispatcher) processingTasks() ([]taskEntry, error) {
	return d.validatedTasks("processing")
}

// validatedTasks 扫描一个状态目录，隔离格式错误的 task 文件，
// 并按 FIFO 顺序返回幸存的条目。
func (d *Dispatcher) validatedTasks(state string) ([]taskEntry, error) {
	entries, err := d.scanDir(state)
	if err != nil {
		return nil, err
	}
	var tasks []taskEntry
	for _, e := range entries {
		parsed, err := d.validateTaskFile(state, e)
		if err != nil {
			if qerr := d.quarantine(state, e); qerr != nil {
				return nil, qerr
			}
			continue
		}
		tasks = append(tasks, parsed)
	}
	sortEntries(tasks)
	return tasks, nil
}

// scanDir 列出普通的 *.json 文件，忽略其他任何内容（sidecar 文件、
// 编辑器残留）。
func (d *Dispatcher) scanDir(state string) ([]string, error) {
	dir := filepath.Join(d.cfg.TasksDir, state)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// validateTaskFile 严格解析一个 task 文件并推导出它的 handle。
func (d *Dispatcher) validateTaskFile(state, name string) (taskEntry, error) {
	raw, err := os.ReadFile(filepath.Join(d.cfg.TasksDir, state, name))
	if err != nil {
		return taskEntry{}, err
	}
	task, err := domain.ParseRetestTask(raw)
	if err != nil {
		return taskEntry{}, fmt.Errorf("%w: %s", errInvalidTask, name)
	}
	created, err := time.Parse(time.RFC3339Nano, task.CreatedAt)
	if err != nil {
		return taskEntry{}, fmt.Errorf("%w: %s", errInvalidTask, name)
	}
	return taskEntry{name: name, handle: task.TaskID, created: created, taskID: task.TaskID}, nil
}

var errInvalidTask = errors.New("invalid task")

// resolveRun 为一个已 claim 的 task 推导幂等键和只读的
// run 状态。
func (d *Dispatcher) resolveRun(t taskEntry) (taskID, hash, runID string, state artifacts.PeekState, err error) {
	return d.resolveRunIn("processing", t)
}

// resolveRunIn 为给定状态目录中的 task 推导幂等键和只读的
// run 状态。inbox 也使用它：幂等索引必须在 claim 之前查询，
// 绝不能在其后（设计 §11.2.4）。
func (d *Dispatcher) resolveRunIn(stateDir string, t taskEntry) (taskID, hash, runID string, state artifacts.PeekState, err error) {
	raw, err := os.ReadFile(filepath.Join(d.cfg.TasksDir, stateDir, t.name))
	if err != nil {
		return "", "", "", 0, err
	}
	task, err := domain.ParseRetestTask(raw)
	if err != nil {
		return "", "", "", 0, fmt.Errorf("%w: %s", errInvalidTask, t.name)
	}
	_, hash, err = domain.NormalizeTask(task)
	if err != nil {
		return "", "", "", 0, err
	}
	state, runID, err = d.cfg.Store.Peek(task.TaskID, hash, d.cfg.KnowledgeVersion)
	return task.TaskID, hash, runID, state, err
}

// quarantine 将格式错误的 task 文件移入 failed/，并附带一份经过脱敏的
// 原因 sidecar。sidecar 绝不回显 task 内容。
func (d *Dispatcher) quarantine(state, name string) error {
	reason := struct {
		SchemaVersion string `json:"schema_version"` // 隔离 sidecar 的 schema 版本（"reprobe.quarantine.v1"）
		ReasonClass   string `json:"reason_class"`   // 脱敏的隔离原因类别
		QuarantinedAt string `json:"quarantined_at"` // 隔离时间戳
	}{
		SchemaVersion: "reprobe.quarantine.v1",
		ReasonClass:   errClassTaskInvalid,
		QuarantinedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(reason)
	if err != nil {
		return err
	}
	if err := moveTask(d.cfg.TasksDir, state, name, "failed", name); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(d.cfg.TasksDir, "failed", name+".reason.json"), raw, 0o644); err != nil {
		return err
	}
	return nil
}

// moveTask 在状态目录之间重命名 task 文件，可选地把文件名
// 规范化为 task handle（设计 §11.2.2：同文件系统内的 rename
// 就是原子的 claim）。
func moveTask(tasksDir, from, fromName, to, toName string) error {
	return os.Rename(
		filepath.Join(tasksDir, from, fromName),
		filepath.Join(tasksDir, to, toName),
	)
}

func sortEntries(tasks []taskEntry) {
	sort.SliceStable(tasks, func(i, j int) bool {
		if tasks[i].created.Equal(tasks[j].created) {
			return tasks[i].taskID < tasks[j].taskID
		}
		return tasks[i].created.Before(tasks[j].created)
	})
}
