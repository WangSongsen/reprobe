# Reprobe

Reprobe is an evidence-first workflow for authorized RTSP credential retests. It records a structured result and a Markdown report so a reviewer can trace each conclusion to its evidence. The versioned [knowledge pack](knowledge/rules.json) implements the deterministic decision rules. Its [provenance notes](knowledge/provenance.md) distinguish derived practice, synthetic cases and public references.

```text
Task → Go validation and dispatch → OctoBus capability → authorized target
                  Evidence ← OctoBus capability ← target response
                  Evidence → Go rules → immutable core → report
                                       ↘ filtered advisory input → Agent
```

Go validates tasks, interprets rules, checks evidence integrity and builds the final result. agent-compose supplies scheduling and Agent orchestration. The Agent can add advisory interpretation through a limited input contract. OctoBus is the capability boundary for target access, and the service behind it binds the requested operation to an allowlisted target and authorization. Direct target access would bypass that boundary and its audit trail.

Run the local verification profile from this checkout with the [preinstalled tools and cached dependencies](docs/local-acceptance.md).

```sh
bash scripts/verify-all.sh
```

The [verification snapshot](docs/local-acceptance.md#verification-snapshot) records the current failed Git history scan and the separate image-reference blocker. Local fixture evidence covers selected parts of the system. Lab integration, the deployed scheduler and provider workflow, cloud deployment and delivery access remain pending. The [requirement trace](docs/requirements.md) records the scope of each check and the remaining evidence.

For a local synthetic demo with the same tools and caches on `PATH`, run `make demo-local`. It first runs the one-minute scheduler fixture, then evaluates the fixed synthetic evidence and prints the temporary directory containing `report.md` and `report.json`. For report replay alone, run `GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go run ./cmd/reprobe-demo` from the repository root. The demo requires no Docker services or device connection and does not run the deployed workflow.
