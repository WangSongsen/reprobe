# OctoBus evidence review

[简体中文指南](../../docs/local-evidence-review.zh-CN.md)

The `evidence-review` service reviews the pinned synthetic bundle `bundle-01`.
The unary method is `reprobereview.v1.EvidenceReviewService/Review`. The
request takes `runId` (1–64 lowercase ASCII letters, digits or hyphens,
starting with a letter or digit) and `evidenceId` (`bundle-01`). The result
separately records the review `runId` and source `evidenceRunId`. A malformed
request returns `invalid_argument` and fixture rejection returns
`failed_precondition`.

## Stage the package offline

Use the repository's locked Node and Go toolchains with the root `npm ci`
tree and Go dependency cache already populated. Build on the same OS and
architecture as the OctoBus daemon.

```sh
deploy/octobus-review/stage.sh /absolute/path/to/new/evidence-review-stage
```

This creates a new directory containing the Node service, its locked runtime
dependencies, protobuf schema, Go worker and pinned fixtures. The stage
command does not connect to a daemon. OctoBus v0.11.0 needs `node` and
`protoc` on the daemon's PATH for import and execution. OctoBus v0.11.0
with `--runtime-hardening=node` blocks the subprocess used to invoke the
Go worker. For a hardened existing daemon, use the separate disposable
local profile below.

## Import into an existing daemon

The first-time commands below assume `OCTOBUS_ADDR` is the chosen daemon,
`OCTOBUS_ADMIN_TOKEN` is in the operator's environment, and
`REVIEW_TOKEN_FILE` refers to a private file holding the new capset token.
The service, instance and capset each use the ID `evidence-review`.
Run these from an operator host with the OctoBus v0.11.0 CLI.

```sh
octo() { octobus --addr "${OCTOBUS_ADDR:?}" "$@"; }
octo service import evidence-review /absolute/path/to/new/evidence-review-stage --build never --offline
octo instance create evidence-review --service evidence-review --runtime-mode on-demand
octo capset create evidence-review --name 'Evidence review'
octo capset add-token evidence-review reviewer --token-file "${REVIEW_TOKEN_FILE:?}"
octo capset add-instance evidence-review evidence-review --no-all-methods
octo capset select-method evidence-review evidence-review reprobereview.v1.EvidenceReviewService/Review
octo catalog evidence-review --connect --json
```

Configure the caller with the capset token as its bearer credential. The
Connect endpoint is
`/capsets/evidence-review/connect/evidence-review/reprobereview.v1.EvidenceReviewService/Review`.
Send a JSON body such as `{"runId":"review-01","evidenceId":"bundle-01"}`.

## Test against a disposable daemon

```sh
deploy/octobus-review/test.sh
```

The harness creates its own daemon on a temporary loopback port, imports
offline, checks authentication, the single-method catalog, the typed result
and request validation, then repeats with separately modified evidence and
rule fixtures. It removes its temporary state and stops its own daemon.
Set `REPROBE_REVIEW_OCTOBUS_BIN` to the native v0.11.0 executable if it is
installed outside the root `node_modules` tree.

To run a scheduler integration with the same disposable setup, use
`deploy/octobus-review/with-daemon.sh <command> [args...]`. During that
command, `REPROBE_REVIEW_ADDR` gives the loopback `host:port` and
`REPROBE_REVIEW_TOKEN_FILE` gives the path to the private token. The
optional `--tamper=evidence` or `--tamper=rules` flag before the command
stages a changed fixture for a rejection case.
