# Reprobe

Reprobe is an evidence-first workflow for authorized RTSP credential retests. It records a structured result and a Markdown report so a reviewer can trace each conclusion to its evidence. The versioned [knowledge pack](knowledge/rules.json) implements the deterministic decision rules. Its [provenance notes](knowledge/provenance.md) distinguish derived practice, synthetic cases and public references.

```text
Task → Go validation and dispatch → OctoBus capability → authorized target
                  Evidence ← OctoBus capability ← target response
                  Evidence → Go rules → immutable core → report
                                       ↘ filtered advisory input → Agent
```

## Architecture

Five layers, one deterministic spine:

| Layer | Role | Key property |
| --- | --- | --- |
| agent-compose | Scheduling, sandboxes, Agent orchestration, LLM provider routing | 60-second tick claims tasks automatically; sticky sandbox |
| OctoBus | Capability gateway: service → instance → capset | Whitelist of exactly one method; access tokens; per-call audit log |
| reprobe (Go CLI) | Task validation, dispatch state machine, rule evaluation, evidence sealing | Deterministic; verdict computed by rules, never by the model |
| docker lab | Four RTSP targets (weak / fixed / noauth / blackhole) | Internal network only, zero published ports |
| artifact store | Tamper-evident case files | HMAC fingerprint, fail-closed, sticky `tampered.json` marker |

Division of labor: everything computable — the retest itself, rule evaluation, integrity checks, formatting — is Go code. The model (via agent-compose) only writes the advisory narrative; it cannot change the verdict. Every capability call goes through OctoBus, whose access log records the caller IP and the run ID (`user_agent: reprobe/run-…`), and the service writes a sanitized evidence stream (`evidence.jsonl`) with per-attempt outcomes and Digest realm fingerprints. The decision rule for `confirmed` requires a rejected anonymous attempt, an accepted historical credential and a rejected negative control against the same realm — a causal proof, not a single "login succeeded".

## Scenario and expected value

Self-selected topic for the practical exam: **deterministic retest and evidence collection for RTSP weak credentials** (a variant of the "vulnerability retest" reference topic).

Traditional weak-credential retests conflate "the server accepted the request" with "the password is valid": a service that accepts anything, or an anonymous-access endpoint, produces false positives, and a model-generated verdict cannot be reproduced or audited. Reprobe's expected value:

- **Causal verdicts** — three-attempt design (anonymous / historical credential / negative control) plus Digest realm-fingerprint comparability; `fixed` requires a healthy challenge and rejection of both the historical password and its control.
- **Auditable evidence** — the sealed core (task, evidence, result), hash manifest and HMAC fingerprint fail closed: one modified byte marks the case tampered for good.
- **Bounded credentials** — passwords exist only in the OctoBus secret; tasks reference `credential_ref` with a four-tuple binding (scope, host, port, path).

## Deployment

- **Local (macOS, Apple Silicon)**: `bash scripts/deploy-local.sh` (idempotent), or step-by-step in [docs/local-deploy-practice.md](docs/local-deploy-practice.md).
- **Fresh machine**: [docs/deploy-fresh-machine.md](docs/deploy-fresh-machine.md), including the OctoBus bootstrap → "reborn" container transition (§5e) required for host-reboot self-healing.
- **Cloud deployment (delivery target)**: Aliyun ECS, CentOS 7 x86_64. SSH access is public-key based (the examiner's key is installed in `authorized_keys`); login address, user and port are delivered in the exam submission form rather than in this public README. Services bind `127.0.0.1` only (7410 platform, 9000 OctoBus); the RTSP lab publishes no host ports; the security group allows SSH only. Platform control plane requires HTTP Basic auth plus an API secret.

## Problems encountered and how they were handled

The operational pitfalls are numbered and documented in [docs/local-deploy-practice.md](docs/local-deploy-practice.md) (pitfalls #1–#12). Highlights:

| # | Problem | Handling |
| --- | --- | --- |
| #11 | OctoBus container did not survive a host reboot (`sleep infinity` + `docker exec` daemon has no restart policy) | Rebuild the container with the daemon as the main process and `--restart=always`; verified by a second reboot with a full end-to-end task |
| #12 | Capability call denied with 403 `ADDRESS_DENIED` after the rebuild (instance started before the network attach; stale node DNS state) | `octobus instance restart`; the canonical rebuild order is `docker create` → `network connect` → `docker start` |
| — | CentOS 7 (glibc 2.17) cannot run Node 24 on the host | Node runs only inside containers; the host uses the Go-built `octobus` CLI |
| — | `cat > /usr/local/bin/shasum` followed a symlink and overwrote the real `sha256sum` binary, causing an infinite self-recursive loop | Killed the loops, replaced the symlink with an `openssl`-based shim via `install`, re-linked with `ln -sfn` |
| — | Docker BuildKit hung on CentOS 7 | `DOCKER_BUILDKIT=0` for the mediamtx rebuild |

## Verification

**Local acceptance profile** (offline, fixture-based): `bash scripts/verify-all.sh`. The [verification snapshot](docs/local-acceptance.md#verification-snapshot) records the currently failing Git-history scan and the image-reference blocker; local fixture evidence covers selected parts of the system. The [requirement trace](docs/requirements.md) records the scope of each check.

**Deployed acceptance** (cloud, live): smoke test, manual teaching run and two post-reboot runs all completed end-to-end with `verdict=confirmed` (`HISTORICAL_ACCEPTED_CONTROL_REJECTED`) and `verify-run` → `ok`; the OctoBus audit trail (`access.log` → `evidence.jsonl` → sealed core) is reproducible on the server. A local synthetic demo with the same tools and caches is available via `make demo-local` — it runs the one-minute scheduler fixture, evaluates the fixed synthetic evidence and prints the temporary directory containing `report.md` and `report.json`. For report replay alone, run `GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go run ./cmd/reprobe-demo` from the repository root. The demo requires no Docker services or device connection and does not run the deployed workflow.
