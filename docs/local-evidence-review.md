# Local evidence-review chain

[简体中文指南](local-evidence-review.zh-CN.md)

The `evidence-review` capability evaluates the pinned synthetic bundle
`bundle-01`. OctoBus imports the service, starts its Node runtime on demand
and exposes one authenticated Connect method. The Go worker produces the
deterministic decision. agent-compose can send selected fields of a successful
review to its advisory model and record the model's text alongside the
decision.

## Run the disposable proof

From the implementation checkout, put Go 1.26.12, Node 24.14.0 and `protoc`
on PATH and make the pinned Go dependency cache and locked root npm modules
available. The launcher uses the cached
`.reprobe/agent-compose-v2612.4.0.tgz` archive by default. Set
`AGENT_COMPOSE_ARCHIVE` to use another copy of the same archive. If OctoBus
v0.11.0 is installed outside the root npm tree, set
`REPROBE_REVIEW_OCTOBUS_BIN` to its executable.

```sh
bash tests/review/local-chain.sh
```

The test runs the pinned agent-compose scheduler, event store and model
adapter in a temporary upstream test process. A fixed test guest forwards
only `reprobe-review-fixture` to the real disposable OctoBus gateway.
The native one-shot timeout is 1,000 ms. Two separate OctoBus instances handle the
untouched and tampered copies of the package. The empty case starts no
OctoBus instance. The HTTP 500 regression uses a fixed loopback gateway
stub and a successful-review-shaped JSON body.

| Tick input | Gateway evidence | Loopback model requests | Persisted scheduler result |
| --- | --- | ---: | --- |
| Pinned bundle | HTTP 200 | 1 | `reviewed`, deterministic `confirmed` and separate advisory text |
| Bundle with changed evidence bytes | HTTP 400, `failed_precondition` / `FIXTURE_INTEGRITY` | 0 | `rejected`, reason only |
| Empty fixture queue | No gateway command event | 0 | `empty` |
| Stub returns a review-shaped body on HTTP 500 | HTTP 500 | 0 | `rejected`, `GATEWAY_HTTP_ERROR` |

Each run prints its persisted scheduler result. On gateway branches the test
reads the linked command cell's audit record, which records the outbound
gateway request's `X-Correlation-ID`, request IDs and HTTP status. The
scheduler requires HTTP 200 and matching review IDs before calling the model.
The clean branch checks the exact model prompt allowlist and the same review
`runId` across the tick, gateway request and log, model input and report.
OctoBus returns `evidenceRunId` `run-01` separately. agent-compose also
assigns its own scheduler history ID to the timer invocation.

The provider is a loopback Chat Completions stub with fixed advisory text.
This proof covers the pinned scheduler and gateway path using the fixed
in-process guest. Production guest networking, an imported agent-compose
project and real model quality require separate validation.

## Place the capability in installed platforms

### OctoBus

1. Select the actual OctoBus daemon and confirm its OS, CPU architecture and
   runtime prerequisites. Stage `deploy/octobus-review/` with its
   [offline stage command](../deploy/octobus-review/README.md#stage-the-package-offline).
   The generated directory is the import input and contains the manifest,
   locked runtime dependencies, protobuf, platform-specific Go worker and
   pinned fixtures.
2. Follow the [existing-daemon import commands](../deploy/octobus-review/README.md#import-into-an-existing-daemon)
   using the chosen daemon address and its admin token. Import the staged
   directory as service `evidence-review`, start it on demand and expose only
   `reprobereview.v1.EvidenceReviewService/Review` through its capset. Create a
   dedicated caller token for that capset. OctoBus v0.11.0 with Node runtime
   hardening blocks the worker subprocess. The disposable profile is
   available for local verification when the installed daemon is hardened.

### agent-compose

1. Use the OctoBus gateway address from the environment that will make the
   request. For a guest container it must be reachable from within that
   container. Configure the capset token through the caller's secret
   configuration. Reserve the admin token for the import operation.
2. Wire a fixed Connect caller into the selected project and send only
   `runId` and `evidenceId` to the installed Review method. Set
   `X-Correlation-ID` to the same review `runId`. Use the evidence-review
   capset token as the bearer credential. Keep the gateway address, token
   and executable outside the tick input and advisory prompt.
3. Use the [fixture script](../tests/review/scheduler.js) to see the branch
   and advisory logic. Its `TICK` data and `reprobe-review-fixture` command
   are supplied by the upstream test harness. An installed project needs its
   own fixed Connect caller, queue source and model configuration before
   this logic can run there. The OctoBus package can be imported
   independently of that project wiring.
