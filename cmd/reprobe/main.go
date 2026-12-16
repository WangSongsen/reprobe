// Command reprobe is the deterministic Go CLI behind the Reprobe Agent. The
// LLM may only launch controlled commands; verdicts, dispatch decisions and
// artifacts are produced here, never by the model.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/WangSongsen/reprobe/internal/app"
	"github.com/WangSongsen/reprobe/internal/artifacts"
	"github.com/WangSongsen/reprobe/internal/dispatcher"
)

// artifactKeyEnv names the runtime HMAC key. It is 32 bytes hex-encoded and
// never written into the artifacts tree.
const artifactKeyEnv = "REPROBE_ARTIFACT_KEY"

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

	dispatch := &cobra.Command{
		Use:   "dispatch",
		Short: "Deterministic scheduler cell commands",
	}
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
			raw, err := json.Marshal(dec)
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(append(raw, '\n'))
			return err
		},
	}
	// The --json flag matches the fixed argv in the scheduler cell
	// (design §5.1). Output is always JSON; the flag documents the contract.
	dispatchNext.Flags().Bool("json", true, "emit the decision as JSON (always on)")
	dispatch.AddCommand(dispatchNext)
	cmd.AddCommand(dispatch)
	return cmd
}

// loadKey reads the runtime HMAC key from the environment. A missing or
// malformed key fails closed: no dispatch may run without artifact integrity.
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

// Compile-time check that the decision JSON is the scheduler cell contract.
var _ = dispatcher.Decision{}
