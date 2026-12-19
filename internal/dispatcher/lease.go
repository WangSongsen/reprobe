package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/WangSongsen/reprobe/internal/artifacts"
)

// probeLease 是唯一的 active-probe 记录（设计 §11.1）。它仅由
// dispatcher 在 inbox→processing claim 之前创建，且仅由 CLI 在
// probe-complete 或 pre-probe 失败归档之后释放。在这两个时点
// 之间崩溃会留下一个 stale lease，由
// ReconcileLease 分类。
type probeLease struct {
	SchemaVersion string `json:"schema_version"` // lease schema 版本（"reprobe.probe-lease.v1"）
	TaskOwner     string `json:"task_owner"`     // 持有 lease 的 task handle
	RunOwner      string `json:"run_owner"`      // CLI 在 probe 开始后附加的 run id（claim-crash 窗口期为空）
	ClaimedAt     string `json:"claimed_at"`     // lease 创建时间
}

const (
	leaseSchemaVersion = "reprobe.probe-lease.v1"
	leaseName          = "probe-lease.json"
	leaseEventsName    = "lease-events.ndjson"
)

var (
	ownerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ReconcileResult 描述一轮调度开始前的 lease 状态。
type ReconcileResult struct {
	LeaseExists   bool // 磁盘上存在 probe lease 文件
	LeaseInvalid  bool // 不可读或 schema 非法：fail closed
	Ownerless     bool // run owner 从未填写：claim-crash 窗口
	OwnerMismatch bool // run owner 属于另一个 task：fail closed
	Reclaimed     bool // stale-after-probe：已删除并记录审计事件
	RunID         string
}

// acquireLease 以排他方式创建 lease。当另一个进程持有它时
// 会以 os.ErrExist 失败；这个竞态正是对相互竞争的 dispatcher
// 的跨进程串行化。
func (d *Dispatcher) acquireLease(taskOwner string) error {
	if !ownerRe.MatchString(taskOwner) {
		return fmt.Errorf("lease: invalid task owner %q", taskOwner)
	}
	lease := probeLease{
		SchemaVersion: leaseSchemaVersion,
		TaskOwner:     taskOwner,
		ClaimedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	path := filepath.Join(d.cfg.StateDir, leaseName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// 写入失败会拆除这个不完整的 lease。remove 之所以安全，
	// 仅仅是因为 O_EXCL 是在本次调用中单独创建该文件的：
	// 没有其他 dispatcher 能持有或替换它，因此清理绝不会
	// 摧毁竞争进程的 lease。
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// AttachRunOwner 记录 CLI 在其 probe 开始后创建的 run id。
// 正是这一契约使 stale-after-probe 回收成为安全操作：lease 带有
// run owner 且其 probe-complete 标记验证通过时才能被回收；
// 没有 owner 则什么都无法证明，系统 fail closed。
//
// 这里的 check-then-write（RunOwner 仍为空）是一个
// read-modify-write 窗口：它只对通过本 Dispatcher 进行的其他写入
// 是原子的，不跨进程。与 artifacts 包的 writeIndex 一样，它依赖
// 单 dispatcher 架构 —— lease 被排他持有，只有持有者的 retest
// 命令才会附加 run owner，因此不会有第二个写入者交错插入。
// 即便未来的多写入者设计允许这种交错，原子 rename 也只会用
// 另一个有效的 lease 替换掉它，绝不会损坏它；由此产生的 owner
// 不匹配会被 ReconcileLease 以 fail-closed 方式捕获，而不是被
// 静默回收。
func (d *Dispatcher) AttachRunOwner(runID string) error {
	if !ownerRe.MatchString(runID) {
		return fmt.Errorf("lease: invalid run owner %q", runID)
	}
	lease, err := d.readLease()
	if err != nil {
		return err
	}
	if lease.RunOwner != "" {
		return fmt.Errorf("lease: run owner already attached")
	}
	lease.RunOwner = runID
	return d.writeLease(lease)
}

// ReleaseLease 在 probe-complete 或 pre-probe 失败归档之后删除 lease。
// 幂等的：lease 不存在不算错误。
func (d *Dispatcher) ReleaseLease() error {
	err := os.Remove(filepath.Join(d.cfg.StateDir, leaseName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ReconcileLease 为一轮调度对 lease 进行分类。
func (d *Dispatcher) ReconcileLease(_ context.Context) (ReconcileResult, error) {
	lease, err := d.readLease()
	if errors.Is(err, os.ErrNotExist) {
		return ReconcileResult{}, nil
	}
	if err != nil {
		// 不可读或被严格解码拒绝（未知字段、重复键、尾部数据）：该 lease
		// 不可信。它作为非法状态 fail closed，且永不被自动删除
		// （设计 §11.2.3）。
		return ReconcileResult{LeaseExists: true, LeaseInvalid: true}, nil
	}
	res := ReconcileResult{LeaseExists: true}
	if lease.SchemaVersion != leaseSchemaVersion ||
		(lease.TaskOwner != "" && !ownerRe.MatchString(lease.TaskOwner)) ||
		(lease.RunOwner != "" && !ownerRe.MatchString(lease.RunOwner)) ||
		canonicalTime(lease.ClaimedAt) == "" {
		res.LeaseInvalid = true
		return res, nil
	}
	if lease.RunOwner == "" {
		res.Ownerless = true
		return res, nil
	}
	// 存在 run owner：仅当 probe-complete 标记和 core manifest 都完全验证
	// 通过时才回收（设计 §11.2.2）。其他任何状态 —— 进行中的 probe、
	// 撕裂写入、篡改 —— 都保持 busy 并 fail closed。
	if err := d.cfg.Store.Verify(lease.RunOwner); err != nil {
		return res, nil
	}
	// 验证通过的 run 证明了自己的 task id（core manifest 被 probe-complete
	// 标记的 HMAC 覆盖）。lease 的 task owner 必须与之匹配：不匹配
	// 意味着这个 lease 描述的并不是那个 run，回收它会授权一次
	// dispatcher 从未授予的 probe（设计 §11.2.3：owner 不匹配则
	// fail closed、busy）。
	taskID, err := d.cfg.Store.TaskID(lease.RunOwner)
	if err != nil {
		return ReconcileResult{}, err
	}
	if taskID != lease.TaskOwner {
		res.OwnerMismatch = true
		return res, nil
	}
	if err := d.ReleaseLease(); err != nil {
		return ReconcileResult{}, err
	}
	if err := d.appendLeaseEvent("stale_after_probe", lease.RunOwner, lease.TaskOwner); err != nil {
		return ReconcileResult{}, err
	}
	res.Reclaimed = true
	res.RunID = lease.RunOwner
	return res, nil
}

func (d *Dispatcher) readLease() (probeLease, error) {
	raw, err := os.ReadFile(filepath.Join(d.cfg.StateDir, leaseName))
	if err != nil {
		return probeLease{}, err
	}
	var lease probeLease
	if err := artifacts.DecodeStrict(raw, &lease); err != nil {
		return probeLease{}, fmt.Errorf("lease: malformed: %w", err)
	}
	return lease, nil
}

func (d *Dispatcher) writeLease(lease probeLease) error {
	raw, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.cfg.StateDir, "lease-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(d.cfg.StateDir, leaseName))
}

// appendLeaseEvent 向 lease 事件日志追加一行经过脱敏的审计记录。
func (d *Dispatcher) appendLeaseEvent(event, runID, taskOwner string) error {
	line := struct {
		Event     string `json:"event"`                // 事件名（如 stale_after_probe）
		RunID     string `json:"run_id,omitempty"`     // 关联 run id（可选）
		TaskOwner string `json:"task_owner,omitempty"` // 关联 task handle（可选）
		At        string `json:"at"`                   // 事件时间戳
	}{
		Event:     event,
		RunID:     runID,
		TaskOwner: taskOwner,
		At:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(d.cfg.StateDir, leaseEventsName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func canonicalTime(s string) string {
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	if v.UTC().Format(time.RFC3339Nano) != s {
		return ""
	}
	return s
}
