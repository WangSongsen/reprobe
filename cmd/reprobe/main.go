// Command reprobe is the deterministic Go CLI behind the Reprobe Agent. The
// LLM may only launch controlled commands; verdicts, dispatch decisions and
// artifacts are produced here, never by the model.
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

// artifactKeyEnv names the runtime HMAC key. It is 32 bytes hex-encoded and
// never written into the artifacts tree.
const artifactKeyEnv = "REPROBE_ARTIFACT_KEY"

// OctoBus wiring (integration task fills the real endpoint).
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
	// The --json flag matches the fixed argv in the scheduler cell
	// (design §5.1). Output is always JSON; the flag documents the contract.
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

	// Each command owns its flag variables: cobra binds parsed values into
	// these pointers at execute time, so sharing a variable between sibling
	// commands makes every command depend on its siblings' flag definitions.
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

// evaluatorVersion is recorded in every result; bump with release artifacts.
const evaluatorVersion = "0.1.0"

// loadKey reads the runtime HMAC key from the environment. A missing or
// malformed key fails closed: no command may run without artifact integrity.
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

// octoBusClient builds the Connect client for the OctoBus gateway. The
// gateway HTTP wrapper injects the capability token and the run-scoped
// User-Agent (design §11.3, offline-tested in internal/app).
func octoBusClient() (app.RetestClient, error) {
	baseURL := os.Getenv(octoBusURLEnv)
	token := os.Getenv(octoBusTokenEnv)
	if baseURL == "" || token == "" {
		return nil, fmt.Errorf("%s and %s are required for the OctoBus call", octoBusURLEnv, octoBusTokenEnv)
	}
	return app.NewOctoBusRetestClient(baseURL, token, http.DefaultClient)
}

// pendingLogFetcher fails loudly until the OctoBus CLI integration lands.
type pendingLogFetcher struct{}

func (pendingLogFetcher) Fetch(_ context.Context, _ string) ([]string, error) {
	return nil, fmt.Errorf("octobus CLI log retrieval is provisioned in the integration task")
}

// printJSON writes the marshaled value to the command's configured output
// stream (default stdout) so callers can redirect it in tests.
func printJSON(cmd *cobra.Command, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}
