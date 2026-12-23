// Command reprobe 是 Reprobe Agent 背后的确定性 Go CLI。LLM
// 只能启动受控命令；verdict、dispatch 决策与 artifact 都在这里产出，
// 绝不来自模型。
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/WangSongsen/reprobe/internal/app"
	"github.com/WangSongsen/reprobe/internal/artifacts"
)

// artifactKeyEnv 是运行时 HMAC 密钥的环境变量名。它是 32 字节十六进制
// 编码，且绝不写入 artifacts 目录树。
const artifactKeyEnv = "REPROBE_ARTIFACT_KEY"

// OctoBus 接线（真实 endpoint 由集成 task 填写）。
const (
	octoBusURLEnv   = "REPROBE_OCTOBUS_URL"
	octoBusTokenEnv = "REPROBE_OCTOBUS_TOKEN"
)

func main() {
	if err := root().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// root 组装命令树。LLM 只能调用这些受控命令，一个任务的生命周期
// 沿这条确定性路径走完：
//
//	task enqueue    严格校验任务并收进 inbox（出队时再校验，双闸防注入）
//	dispatch next   一轮确定性调度决策（不调模型、不接触目标）
//	retest          经 OctoBus 探测目标、按规则包评估 evidence、封存 core
//	advisory submit 校验模型输出并暂存（确定性字段在 schema 之外不可达）
//	finalize        重校验 core、组装报告、写 completion 封存 run
//	verify-run      端到端验收已完成 run，产出机器可读 outcome
//	audit attach    宿主机审计：把 gateway 日志哈希钉进 audit manifest
func root() *cobra.Command {
	var (
		tasksRoot      string
		artifactsRoot  string
		knowledgeRules string
	)
	cmd := &cobra.Command{
		Use:           "reprobe",
		Short:         "Deterministic RTSP retest evidence CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	// 三个根路径构成信任边界：tasks 是任务状态机（四态目录），
	// artifacts 是受 HMAC+SHA-256 保护的证据存储（见 internal/artifacts
	// 的信任模型），knowledge rules 是评估 evidence、推导 verdict 的
	// 机器可读规则包。
	cmd.PersistentFlags().StringVar(&tasksRoot, "tasks-root", "tasks", "task state directory (inbox/processing/done/failed)")
	cmd.PersistentFlags().StringVar(&artifactsRoot, "artifacts-root", "artifacts", "artifact store root (runs/, state/)")
	cmd.PersistentFlags().StringVar(&knowledgeRules, "knowledge-rules", "knowledge/rules.json", "machine-readable rule pack")

	env := func() (app.Env, error) {
		key, err := loadKey()
		if err != nil {
			return app.Env{}, err
		}
		return app.Env{
			TasksDir:         tasksRoot,
			ArtifactsRoot:    artifactsRoot,
			KnowledgeRules:   knowledgeRules,
			Key:              key,
			EvaluatorVersion: evaluatorVersion,
		}, nil
	}

	// dispatch：确定性 scheduler cell。每轮从任务状态机推导一个动作
	// （run_agent / resume_advisory / finalize_without_model /
	// archive_done / busy / noop），JSON 输出供编排器消费。
	dispatch := &cobra.Command{Use: "dispatch", Short: "Deterministic scheduler cell commands"}
	// --json 标志与 scheduler cell 中固定的 argv 一致（设计 §5.1）。
	// 输出始终是 JSON；该标志用于说明这一契约。
	dispatchNext := &cobra.Command{
		Use:   "next",
		Short: "Run one deterministic scheduler round",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key, err := loadKey()
			if err != nil {
				return err
			}
			dec, err := app.DispatchNext(cmd.Context(), app.DispatchConfig{
				TasksDir:       tasksRoot,
				ArtifactsRoot:  artifactsRoot,
				KnowledgeRules: knowledgeRules,
				Key:            key,
			})
			if err != nil {
				return err
			}
			return printJSON(cmd, dec)
		},
	}
	dispatchNext.Flags().Bool("json", true, "emit the decision as JSON (always on)")
	dispatch.AddCommand(dispatchNext)
	cmd.AddCommand(dispatch)

	// task enqueue：任务入队的第一道闸。enqueue 时严格校验 schema，
	// dispatcher 出队时还会再校验一遍，绕过校验的文件不可能到达模型。
	task := &cobra.Command{Use: "task", Short: "Task admission commands"}
	enqueueFile := ""
	enqueue := &cobra.Command{
		Use:   "enqueue",
		Short: "Strictly validate a task and admit it to the inbox",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := env()
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(enqueueFile)
			if err != nil {
				return err
			}
			id, err := app.RunEnqueue(e, raw)
			if err != nil {
				return err
			}
			return printJSON(cmd, map[string]string{"task_id": id})
		},
	}
	enqueue.Flags().StringVar(&enqueueFile, "file", "", "task JSON file to admit")
	_ = enqueue.MarkFlagRequired("file")
	task.AddCommand(enqueue)
	cmd.AddCommand(task)

	// 每个命令持有自己的标志变量：cobra 在执行时把解析出的值绑定到
	// 这些指针上，因此兄弟命令之间共享变量会让每个命令依赖兄弟命令的
	// 标志定义。
	var retestHandle, retestAlias string
	// retest：核心探测动作。解析幂等键 → OctoBus 探测目标 → 按规则包
	// 确定性评估 evidence → 封存 core 并释放 lease。--task-handle 是
	// dispatcher 签发的不透明句柄（先过 ValidHandle，防路径注入），
	// --asset-alias 是报告中的资产别名，与真实探测地址解耦。
	retest := &cobra.Command{
		Use:   "retest",
		Short: "Probe one claimed task through OctoBus and seal the evidence",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := env()
			if err != nil {
				return err
			}
			if !app.ValidHandle(retestHandle) {
				return fmt.Errorf("invalid task handle %q", retestHandle)
			}
			client, err := octoBusClient()
			if err != nil {
				return err
			}
			if err := app.RunRetest(cmd.Context(), e, client, retestHandle, retestAlias); err != nil {
				return err
			}
			return printJSON(cmd, map[string]string{"status": "probed", "task_handle": retestHandle})
		},
	}
	retest.Flags().StringVar(&retestHandle, "task-handle", "", "dispatcher-issued opaque task handle")
	_ = retest.MarkFlagRequired("task-handle")
	retest.Flags().StringVar(&retestAlias, "asset-alias", "", "configured asset alias for the report")
	cmd.AddCommand(retest)

	var advisoryRun string
	// advisory submit：模型输出的唯一受控入口。从 stdin 读模型生成的
	// advisory，按契约校验后暂存进 run 的 staging；verdict 等确定性
	// 字段不在 schema 里，模型在构造上就写不了。
	advisory := &cobra.Command{Use: "advisory", Short: "Advisory staging commands"}
	advisorySubmit := &cobra.Command{
		Use:   "submit",
		Short: "Validate model output against the advisory contract and stage it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := env()
			if err != nil {
				return err
			}
			raw, err := io.ReadAll(cmd.InOrStdin())
			if err != nil {
				return err
			}
			if err := app.RunAdvisorySubmit(e, advisoryRun, raw); err != nil {
				return err
			}
			return printJSON(cmd, map[string]string{"status": "staged", "run_id": advisoryRun})
		},
	}
	advisorySubmit.Flags().StringVar(&advisoryRun, "run", "", "run id to stage the advisory for")
	_ = advisorySubmit.MarkFlagRequired("run")
	advisory.AddCommand(advisorySubmit)
	cmd.AddCommand(advisory)

	var finalizeRun, finalizeAlias string
	// finalize：封存动作。重校验 core 后组装 report 与 audit manifest，
	// 写 completion 标记。封存后 run 变为可复用（ActionReuse），
	// 绝不允许重新认证目标。
	finalize := &cobra.Command{
		Use:   "finalize",
		Short: "Re-verify the core, assemble the report and seal the run",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := env()
			if err != nil {
				return err
			}
			if err := app.RunFinalize(cmd.Context(), e, finalizeRun, finalizeAlias); err != nil {
				return err
			}
			return printJSON(cmd, map[string]string{"status": "finalized", "run_id": finalizeRun})
		},
	}
	finalize.Flags().StringVar(&finalizeRun, "run", "", "run id to finalize")
	_ = finalize.MarkFlagRequired("run")
	finalize.Flags().StringVar(&finalizeAlias, "asset-alias", "", "configured asset alias for the report")
	cmd.AddCommand(finalize)

	var verifyRunID string
	// verify-run：验收/审计入口。端到端复查知识包版本、跨 artifact
	// 绑定、evidence 引用与规则 id，返回机器可读 outcome。
	verifyRun := &cobra.Command{
		Use:   "verify-run",
		Short: "Re-check one completed run end to end",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := env()
			if err != nil {
				return err
			}
			out, err := app.RunVerifyRun(cmd.Context(), e, verifyRunID)
			if err != nil {
				return err
			}
			return printJSON(cmd, json.RawMessage(out))
		},
	}
	verifyRun.Flags().StringVar(&verifyRunID, "run", "", "run id to verify")
	_ = verifyRun.MarkFlagRequired("run")
	cmd.AddCommand(verifyRun)

	var auditRun string
	// audit attach：宿主机侧审计命令。把 OctoBus gateway 日志哈希钉进
	// run 的 audit manifest；agent sandbox 绝不运行它。
	audit := &cobra.Command{Use: "audit", Short: "Host-side audit commands"}
	auditAttach := &cobra.Command{
		Use:   "attach",
		Short: "Attach OctoBus gateway log hashes to the run manifest",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := env()
			if err != nil {
				return err
			}
			return app.RunAuditAttach(cmd.Context(), e, auditRun, pendingLogFetcher{})
		},
	}
	auditAttach.Flags().StringVar(&auditRun, "run", "", "run id to attach audit logs to")
	_ = auditAttach.MarkFlagRequired("run")
	audit.AddCommand(auditAttach)
	cmd.AddCommand(audit)

	return cmd
}

// evaluatorVersion 记录在每份 result 中；发布 artifact 时同步递增。
const evaluatorVersion = "0.1.0"

// loadKey 从环境中读取运行时 HMAC 密钥。密钥缺失或格式错误时
// fail closed：没有 artifact 完整性保证，任何命令都不得运行。
func loadKey() (artifacts.Key, error) {
	var key artifacts.Key
	raw := os.Getenv(artifactKeyEnv)
	if raw == "" {
		return key, fmt.Errorf("%s is required (32 bytes hex-encoded)", artifactKeyEnv)
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != len(key) {
		return key, fmt.Errorf("%s must be %d bytes hex-encoded", artifactKeyEnv, len(key))
	}
	copy(key[:], b)
	if key == (artifacts.Key{}) {
		return key, fmt.Errorf("%s must not be all zeros", artifactKeyEnv)
	}
	return key, nil
}

// octoBusClient 构建面向 OctoBus gateway 的 Connect 客户端。gateway
// HTTP 包装器注入 capability token 与按 run 区分的 User-Agent（设计
// §11.3，在 internal/app 中离线测试）。
func octoBusClient() (app.RetestClient, error) {
	baseURL := os.Getenv(octoBusURLEnv)
	token := os.Getenv(octoBusTokenEnv)
	if baseURL == "" || token == "" {
		return nil, fmt.Errorf("%s and %s are required for the OctoBus call", octoBusURLEnv, octoBusTokenEnv)
	}
	return app.NewOctoBusRetestClient(baseURL, token, http.DefaultClient)
}

// pendingLogFetcher 在 OctoBus CLI 集成落地之前会明确报错。
type pendingLogFetcher struct{}

func (pendingLogFetcher) Fetch(_ context.Context, _ string) ([]string, error) {
	return nil, fmt.Errorf("octobus CLI log retrieval is provisioned in the integration task")
}

// printJSON 把序列化后的值写入命令配置的输出流（默认 stdout），
// 以便调用方在测试中重定向它。
func printJSON(cmd *cobra.Command, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}
