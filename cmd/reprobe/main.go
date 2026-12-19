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
