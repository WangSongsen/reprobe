package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"connectrpc.com/connect/v2"
	v1 "github.com/WangSongsen/reprobe/gen/go/reprobe/v1"
	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/domain"
	"github.com/WangSongsen/reprobe/internal/evaluator"
)

// RetestClient 是 capability 接缝：真实的 Connect 客户端在 OctoBus
// 集成 task 中接线，测试注入 fake。CLI 绝不直接与目标网络通信。
type RetestClient interface {
	Retest(ctx context.Context, req *v1.RetestRTSPWeakCredentialRequest) (*v1.RetestRTSPWeakCredentialResponse, error)
}

// Probe budget 由 SAF-004 固定；数值由服务策略定义。
const (
	attemptTimeoutMs = 3000
	totalTimeoutMs   = 20000
)

// ValidHandle 报告 dispatcher 签发的不透明 handle 在语法上是否可以
// 在固定的 task 根目录下安全解析。
func ValidHandle(handle string) bool {
	return domain.ValidIdentifier(handle)
}

// RunRetest 为一个已 claim 的 task 执行受控 probe：校验 handle，
// 解析 idempotency key，调用 OctoBus，确定性评估 evidence，封存 core
// 并释放 lease。pre-probe 失败会将 task 归档并写入脱敏后的失败 artifact。
func RunRetest(ctx context.Context, env Env, client RetestClient, handle, alias string) error {
	if !ValidHandle(handle) {
		return fmt.Errorf("invalid task handle %q", handle)
	}
	taskPath := filepath.Join(env.TasksDir, "processing", handle+".json")
	info, err := os.Lstat(taskPath)
	if err != nil {
		return fmt.Errorf("task %q is not claimed: %w", handle, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("task %q is not a regular file", handle)
	}
	taskRaw, err := os.ReadFile(taskPath)
	if err != nil {
		return err
	}
	task, err := domain.ParseRetestTask(taskRaw)
	if err != nil {
		return fmt.Errorf("task artifact: %w", err)
	}
	_, hash, err := domain.NormalizeTask(task)
	if err != nil {
		return err
	}
	rules, err := env.Rules()
	if err != nil {
		return err
	}
	store, err := env.Store()
	if err != nil {
		return err
	}
	run, action, err := store.Begin(task.TaskID, hash, rules.KnowledgeVersion())
	if err != nil {
		return err
	}
	switch action {
	case artifacts.ActionProbe:
	case artifacts.ActionResume:
		return fmt.Errorf("run %s is probe-complete; use finalize", run.ID())
	case artifacts.ActionReuse:
		return fmt.Errorf("run %s is already completed", run.ID())
	}
	d, err := env.Dispatcher(store, rules.KnowledgeVersion())
	if err != nil {
		return err
	}
	if err := d.AttachRunOwner(run.ID()); err != nil {
		return err
	}
	fail := func(class string) error {
		// 每条退出路径都携带已分类的失败：清理错误绝不能掩盖失败
		// artifact 所记录的脱敏类别。
		_, werr := env.WriteFailureArtifact(task.TaskID, run.ID(), class, time.Now().UTC().Format(time.RFC3339Nano))
		if werr != nil {
			return fmt.Errorf("probe failed (%s): write failure artifact: %w", class, werr)
		}
		if merr := env.MoveTaskToFailed(handle); merr != nil {
			return fmt.Errorf("probe failed (%s): archive task: %w", class, merr)
		}
		if lerr := d.ReleaseLease(); lerr != nil {
			return fmt.Errorf("probe failed (%s): release lease: %w", class, lerr)
		}
		return fmt.Errorf("probe failed (%s)", class)
	}

	req := &v1.RetestRTSPWeakCredentialRequest{
		RunId:                   run.ID(),
		ScopeId:                 task.Authorization.ScopeID,
		AuthorizationReceiptRef: task.Finding.SourceFindingID,
		TargetAlias:             alias,
		Host:                    task.Target.Host,
		Port:                    uint32(task.Target.Port),
		Path:                    task.Target.Path,
		CredentialRef:           task.Finding.CredentialRef,
		AttemptTimeoutMs:        attemptTimeoutMs,
		TotalTimeoutMs:          totalTimeoutMs,
	}
	resp, err := client.Retest(ctx, req)
	if err != nil {
		return fail(classifyRPCError(err))
	}
	if resp == nil || resp.Evidence == nil {
		return fail("protocol_error")
	}
	bundle, err := domain.EvidenceFromProto(resp.Evidence, run.ID())
	if err != nil {
		return fail("invalid_evidence")
	}
	evidenceJSON, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	result, err := evaluator.Evaluate(rules, bundle)
	if err != nil {
		return err
	}
	resultJSON, err := json.Marshal(domain.RetestResult{
		SchemaVersion:      "reprobe.result.v1",
		TaskID:             task.TaskID,
		RunID:              run.ID(),
		Verdict:            result.Verdict,
		ReasonCode:         result.ReasonCode,
		EvidenceRefs:       result.EvidenceRefs,
		KnowledgeRuleIDs:   result.KnowledgeRuleIDs,
		KnowledgeVersion:   rules.KnowledgeVersion(),
		EvaluatorVersion:   env.EvaluatorVersion,
		NormalizedTaskHash: hash,
		EvaluatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	if err := run.WriteCore(taskRaw, evidenceJSON, resultJSON); err != nil {
		return err
	}
	if err := run.MarkProbeComplete(); err != nil {
		return err
	}
	return d.ReleaseLease()
}

// classifyRPCError 将 Connect 错误码映射为脱敏后的失败类别，
// 绝不暴露错误文本（错误文本可能携带目标数据）。
func classifyRPCError(err error) string {
	switch connect.CodeOf(err) {
	case connect.CodePermissionDenied:
		return "policy_denied"
	case connect.CodeResourceExhausted:
		return "resource_exhausted"
	case connect.CodeDeadlineExceeded:
		return "deadline_exceeded"
	default:
		return "rpc_error"
	}
}
