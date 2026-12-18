# Requirement trace

Each row identifies the evidence available from the [local verification profile](local-acceptance.md) or a gap. **Local evidence** means the listed executable check exercises the stated portion. **Unverified** means integration evidence or review is still needed. **Deferred** means the cloud phase is pending.

| ID | Status | Check | Evidence or remaining work |
| --- | --- | --- | --- |
| FR-001 | local evidence | `scheduler-fixture` | Live end-to-end: seeded task → tick → run_agent → child Agent Run → real RTSP probe (anonymous 401 / historical 200+SDP / negative 401) → verdict confirmed → advisory staged → zero-model finalize → completion.json + task archived done. Audit access-log row correlates the run id via User-Agent. |
| FR-002 | local evidence | `scheduler-fixture` | Live daemon deployed from the pinned v2612.4.0 build; `project ls` returns the reprobe project, its agent and scheduler. |
| FR-003 | local evidence | `scheduler-fixture` | Synthetic fixture plus live evidence: a real daemon interval fired at 60 s (8 ms skew) and completed command-cell runs; a queued task produced a child Agent Run. |
| FR-004 | local evidence | `scheduler-fixture` | Live run: sandbox Agent (claude-cli) reached deepseek via the daemon LLM facade (8+ `anthropic/v1/messages` 200s). Agent reported the failed OctoBus probe honestly with no fabricated advice; daemon logs show no secret material. |
| FR-005 | local evidence | `rules` | Deterministic outcomes replay without model input. Review the live advisory boundary separately. |
| FR-006 | local evidence | `contract` | Containerized daemon (lab network) deployed from the pinned 0.11.0 build; service, instance and capset queryable over the host loopback mapping. |
| FR-007 | local evidence | `contract` | Live catalog whitelist exposes exactly one method; authorization rejection covered by e2e (token enforcement, unbound target). |
| FR-008 | local evidence | `contract` | e2e audit correlation: exactly one access-log record per run with the User-Agent reprobe/<run_id>; the agent sandbox has no route to the target network. |
| FR-009 | local evidence | `reports`, `rules` | Reports reject orphan evidence references and the evaluator covers inconclusive fixtures. |
| FR-010 | local evidence | `rules` | Golden outcomes change after removing executable rules. |
| FR-011 | local evidence | `evidence` | The test store writes and binds fixture work products. A complete deployed run and redaction review are pending. |
| FR-012 | local evidence | `reports` | JSON and Markdown outputs exercise report fields and advisory labeling. |
| FR-013 | local evidence | `contract` | The local descriptor checks RPC and field shape. Cross-language generated output and a live integration run remain open. |
| FR-014 | local evidence | `contract` | Live e2e: policy refusals return Connect errors with sanitized failure artifacts (reason code, no secrets, no raw target); zero-work denial paths pinned by service unit tests. |
| FR-015 | local evidence | `domain`, `evidence` | Strict task parsing and store-generated identifiers cover the local boundary. Verify the CLI-to-audit chain separately. |
| FR-016 | local evidence | `domain` | Task syntax and schema fixtures reject invalid input. CLI-level zero-network evidence remains open. |
| FR-017 | unverified | — | Verify field allowlists on trigger and advisory requests, handle containment and Agent tool isolation. |
| FR-018 | local evidence | `evidence`, `reports` | Store tests exercise advisory guards; report fixtures mark advisory output non-authoritative. |
| FR-019 | local evidence | `domain` | Attempt-field validation covers status, outcome and nullable timing. Live timing and connection reuse remain open. |
| FR-020 | local evidence | `scheduler-fixture` | The synthetic empty command cell stays on the no-model path. Real dispatch, leases, crash recovery and fallback execution remain open. |
| DK-001 | local evidence | `rules` | Rule loading and evaluation test schema, extensibility and null semantics. |
| DK-002 | unverified | — | Review sources and sample sizes for any thresholds or performance claims. |
| DK-003 | local evidence | `rules` | Schema and loader check rule limitations, unusable fields and rejection of invalid facts. |
| DK-004 | local evidence | `rules` | Golden and malformed-evidence cases exercise the decision boundary. Review the operator handoff separately. |
| DK-005 | unverified | — | Review public standards as sources and independently attribute project-derived observations. |
| DK-006 | unverified | — | Review sample provenance and labels against their actual origin. |
| DK-007 | local evidence | `rules` | Goldens and ablation demonstrate verdict changes caused by evidence conditions. |
| DK-008 | local evidence | `rules` | Test the derived synthetic negative-control acceptance outcome, its reason and ablation. |
| SAF-001 | unverified | — | Verify allowlist enforcement, resolved-address policy and actual pinned dial target. |
| SAF-002 | unverified | — | Verify target and credential reference binding with zero requests on rejection. |
| SAF-003 | unverified | — | Verify read-only method and approved attempt restrictions with lab packet evidence. |
| SAF-004 | unverified | — | Verify the single service instance, concurrency refusal, timing limits and cleanup in the lab. |
| NFR-001 | local evidence | `git-secrets` | Pinned Gitleaks scans history reachable from HEAD and reports zero matches (the fake lab password fixture is allowlisted). Manual review and other branches remain outside this check. |
| NFR-002 | unverified | — | Review credential injection in the deployed runtime. |
| NFR-003 | unverified | — | Exercise local container and daemon recovery. Cloud host recovery follows in the cloud phase. |
| NFR-004 | local evidence | `scheduler-fixture` | Daemon binds 127.0.0.1 only (0.0.0.0 rejected by review); unauthenticated RPCs return `unauthenticated` until `auth login` with the bearer token. Sandbox reaches it via host.docker.internal without widening the listen address. |
| NFR-005 | unverified | — | Inspect local OctoBus port bindings and external reachability. |
| NFR-006 | local evidence | `locks`, `rules` | Check dependency baselines and deterministic golden replay. Image audit and clean builds remain open. |
| NFR-007 | local evidence | `evidence` | The artifact store covers fixture idempotence and recovery. Combined dispatch and target request counts remain open. |
| NFR-008 | unverified | — | Capture and review real workflow data, logs and both model input boundaries for disclosure. |
| NFR-009 | local evidence | `requirements` | Tests cover the local command's result semantics. Live state and runtime logs require separate evidence. The Git history scan has its own result. |
| NFR-010 | local evidence | `evidence`, `reports` | Core byte and manifest tampering fail closed in the store; advisory remains separate. Verify the complete retry path separately. |
| NFR-011 | unverified | — | Verify keyed fingerprints and secret isolation at the service boundary. |
| DOC-001 | unverified | — | Review the README, scenario, operation and deployment guidance at delivery. |
| DOC-002 | unverified | — | Review the orchestration and capability boundary explanation. |
| DOC-003 | unverified | — | Review rule provenance and trace the executable knowledge pack to its consumer. |
| DOC-004 | unverified | — | Review authentic issue records and their supporting evidence. |
| DOC-005 | unverified | — | Confirm the authorized handoff after deployment through a controlled channel. |
| DOC-006 | unverified | — | Review architecture, data flow and trust boundaries against the actual deployment. |
| DOC-007 | unverified | — | Compare documented lab, local and cloud controls to each environment's observed settings. |
| REPO-001 | unverified | — | Check authorized repository access and the delivered revision. |
| REPO-002 | local evidence | `git-boundary` | Protected paths and the Git index are checked locally. See the dedicated history scan for secrets. File provenance still needs review. |
| REPO-003 | local evidence | `git-boundary` | Portable root ignores are checked with rejection fixtures. Secret scanner enforcement in hooks and CI remains open. |
| DEL-001 | unverified | — | Check the final submission and controlled access handoff. |
| DEP-001 | deferred | — | Cloud host preparation is pending. |
| DEP-002 | deferred | — | Cloud container tooling and daemon deployment depend on a prepared host. |
| DEP-003 | deferred | — | Reviewer access and source restrictions depend on the host and approved access details. |
| DEP-004 | deferred | — | Validate reboot recovery, remote access and public exposure after cloud deployment. |
| NEG-001 | unverified | — | Public standards alone do not establish practice-derived knowledge. Review the distinct contribution and its provenance. |
| NEG-002 | local evidence | `rules` | Prompt text cannot substitute for consumed rule data. Rule removal changes the offline golden outcome, and the evaluator accepts no Prompt input. |
| NEG-003 | unverified | — | Agent text alone cannot establish workflow completion. Require correlated artifacts and audit evidence across all five stages. |
| NEG-004 | unverified | — | An instance in a capset does not prove least privilege. Check the exact method catalog and failed unauthorized requests. |
| NEG-005 | unverified | — | A cloud firewall cannot establish local listener or container isolation. Inspect bindings and demonstrate the absence of a direct Agent route separately. |
| NEG-006 | unverified | — | Synthetic evidence cannot substitute for real records. Review sample labels and provenance for any claim about production. |
