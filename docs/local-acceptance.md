# Local verification

Run `bash scripts/verify-all.sh` from the implementation checkout. Use the existing tools on `PATH`: Go 1.26.12, Node 24.14.0, Buf 1.76.0, Gitleaks 8.24.2, Bash, Git with SHA-256 repository support and standard archive tools. Provide cached Go modules and the installed npm dependencies from the lockfile. The scheduler uses the pinned archive at `.reprobe/agent-compose-v2612.4.0.tgz` or the cached archive selected by `AGENT_COMPOSE_ARCHIVE`. The fixture verifies its SHA-256 digest. The repository boundary check expects the origin, branch and initial ancestor in [ADR 0001](adr/0001-repository-identity-and-publication-boundary.md).

The profile runs an allowlist of commands with Go module and toolchain downloads disabled. The scheduler fixture opens a synthetic model counter on loopback and takes about one minute. The verification writes temporary test files and compiler caches. It reads the selected checkout and its Git history and performs no deployments.

| Check | Scope |
| --- | --- |
| `contract` | Local Buf descriptor and protobuf wire shape |
| `domain` | Task, result and evidence validation |
| `evidence` | Artifact integrity, recovery, tampering and advisory guards |
| `reports` | Markdown and JSON reports and evidence references |
| `rules` | Rule schema, offline evaluation, goldens and ablation |
| `image-fixtures` | Parser and pinning fixtures for the image audit |
| `locks` | Dependency pins and lock baselines |
| `git-boundary` | Git publication configuration and portable ignore rules, with local failure fixtures |
| `git-secrets` | Redacted Gitleaks scan of history reachable from `HEAD` |
| `scheduler-fixture` | Pinned agent-compose command-cell scheduler with a fixture runtime and loopback-only counter |
| `requirements` | Approved trace IDs and verification status semantics |

The independent `image-references` audit checks the declared Compose service images and named base and runner declarations. It reports `blocked` when its only diagnostics are unverified references and `fail` for malformed inputs or execution errors. Its diagnostics identify each affected reference. The audit reads repository files. Runtime image selection and local image contents require additional checks.

## Results and exit codes

Standard output contains one JSON object with `profile`, `localStatus`, `acceptanceStatus`, `checks`, `imageAudit`, `blockers` and `exitCode`. Each check includes an ID, scope, status and child exit code. A missing command or a signal can produce a null child exit code and a failed check. Missing Node yields a failed bootstrap and a null image audit. Human-readable diagnostics and child output go to standard error.

| Exit code | Meaning |
| --- | --- |
| `1` | A local check failed, a tool is missing or the audit could not complete normally. |
| `2` | Local checks passed and full acceptance still has open gates. |

This bounded entry point always leaves full acceptance blocked. The exit code reflects the overall acceptance state, while `localStatus` reports the local gate. The existing per-run CLI verification retains its separate contract.

## Verification snapshot

The 2026-12-17 verification exited 1 with ten local checks passing, one local check failing and acceptance blocked.

- Gitleaks 8.24.2 returned exit 1 with one `generic-api-key` match in the history of `tests/e2e/lab_test.go` (commit `a250b8a`, line 71). The source labels the value a test-only fixture. The scan result remains a local gate failure.
- The image-reference audit returned exit 1 with 11 unverified declarations. The gate reports this as an acceptance blocker. The audit exercised no image pull or launch.

The synthetic scheduler fixture checks one positive-control model request and zero child runs, model requests, LLM events or Agent events on the empty timer tick, observed after 60.026 seconds. The queued synthetic case exercises command-cell branching. Live Docker evidence, OctoBus integration and the deployed scheduler with the actual dispatcher and configured provider remain pending. Cloud infrastructure and delivery access remain deferred as described in the [requirement trace](requirements.md).
