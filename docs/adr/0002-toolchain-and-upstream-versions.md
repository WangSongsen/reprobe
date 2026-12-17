# ADR 0002 — Local toolchain and upstream contracts

Accepted for local checks on macOS arm64. Container integration is blocked.
All observations below are UTC on 2026-12-16. Hashes are SHA-256 unless
marked otherwise. The source build minima below come from module manifests.
They do not require installing extra Go versions to run prebuilt binaries.

## Reproduce the local gate

Put the exact Go, Node, Buf and Gitleaks binaries below on PATH. Save
these three upstream archives without extracting them. npm runs from a
verified private extraction with the pinned Node executable.

```sh
mkdir -p .reprobe
curl -fLsS https://registry.npmjs.org/npm/-/npm-11.12.1.tgz -o .reprobe/npm-11.12.1.tgz
curl -fLsS https://codeload.github.com/chaitin/agent-compose/tar.gz/refs/tags/v2612.4.0 -o .reprobe/agent-compose-v2612.4.0.tgz
curl -fLsS https://github.com/bluenviron/mediamtx/releases/download/v1.22.1/mediamtx_v1.22.1_linux_arm64.tar.gz -o .reprobe/mediamtx_v1.22.1_linux_arm64.tar.gz
export GOTOOLCHAIN=local GOWORK=off
make test
```

The first run needs the Go module proxy and npm registry. Override archive
locations with `NPM_ARCHIVE`, `AGENT_COMPOSE_ARCHIVE` and `MEDIAMTX_ARCHIVE`.
The gate checks executable bytes, the npm lock and the SDK decision.
At 01:54:01 the registry tarball matched the npm SHA-512 below. The
`--install` path invokes `ci --ignore-scripts` through the same verified
CLI as the version check. PATH npm is never used.

The gate checks full SHA-256 hashes of go.mod and go.sum before the first
Go invocation. It validates the module, requirements, allowed tool paths
and absence of replacements, downloads the full module graph, verifies
its cache and rechecks the files before invoking either generator.
Any module or npm lock update needs a fresh review of the corresponding
hash in `scripts/check-locks.mjs`. The gate also reports the unresolved
OCI checks. `make check-images` must fail until verified
platform digests replace the block. Do not run or pull images by tag.

## Host releases

Checked the release feeds at 01:34:26 and downloaded the archives starting
at 01:34:59. Verified Node's extracted executable at 01:42:43.

| Artifact | License and requirement | Hash or integrity |
| --- | --- | --- |
| [Go 1.26.12](https://go.dev/dl/#go1.26.12) darwin-arm64.tar.gz | BSD-3-Clause, newest stable 1.26 patch in the [Go feed](https://go.dev/dl/?mode=json&include=all) at check time | `8b4ad658d0e26c675a8ea1577dd19720e0abaa71d1b74745fb780e271889674d` |
| [Node 24.14.0](https://nodejs.org/dist/v24.14.0/SHASUMS256.txt) darwin-arm64.tar.gz | MIT with bundled third-party notices, macOS arm64 | `a1a54f46a750d2523d628d924aab61758a51c9dad3e0238beb14141be9615dd3` |
| [npm 11.12.1](https://registry.npmjs.org/npm/11.12.1), metadata checked at 01:42:37 | Artistic-2.0, Node ^20.17.0 or >=22.9.0 | `sha512-zcoUuF1kezGSAo0CqtvoLXX3mkRqzuqYdL6Y5tdo8g69NVV3CkjQ6ZBhBgB4d7vGkPcV6TcvLi3GRKPDFX+xTA==` |
| [Buf v1.76.0](https://github.com/bufbuild/buf/releases/tag/v1.76.0) buf-Darwin-arm64 | Apache-2.0, builds with Go >=1.26.7 | `e911a56bc976944429e4435e754a7bcd2431354e797be622eeed891611f2664c` |
| [Gitleaks v8.24.2](https://github.com/gitleaks/gitleaks/releases/download/v8.24.2/gitleaks_8.24.2_checksums.txt) darwin_arm64.tar.gz | MIT, Go >=1.23.0 | `90d13686937ac7429b97a3acbf1e1d0ce90d92ae2d0cf46a690bd8ae5230bea0` |

The Gitleaks archive matches ADR 0001. The script additionally checks the
extracted executable. Automatic Go toolchain downloads are disabled for
all Make targets and shell gates. For a direct Go invocation export
`GOTOOLCHAIN=local` first.

## Libraries and local generators

Go proxy metadata checked at 01:35:06 and module checksums fetched at
01:38:55. The exact module and go.mod sums are in [go.sum](../../go.sum).
Use `go tool protoc-gen-go` and `go tool protoc-gen-connect-go` from this
module and `node_modules/.bin/protoc-gen-es`. Buf needs no remote plugins.

| Module | Version | Minimum Go | License |
| --- | --- | --- | --- |
| [Connect Go v2 and its generator](https://github.com/connectrpc/connect-go/blob/v2.0.1/go.mod) | [v2.0.1](https://github.com/connectrpc/connect-go/releases/tag/v2.0.1) | 1.26.0 | Apache-2.0 |
| [Protobuf and its generator](https://github.com/protocolbuffers/protobuf-go/blob/v1.36.12/go.mod) | v1.36.12 | 1.23 | BSD-3-Clause |
| [Cobra](https://github.com/spf13/cobra/blob/v1.10.2/go.mod) | v1.10.2 | 1.15 | Apache-2.0 |
| [JSON Schema](https://github.com/santhosh-tekuri/jsonschema/blob/v6.0.3/go.mod) | v6.0.3 | 1.21 | Apache-2.0 |

The Connect module is `connectrpc.com/connect/v2`. Its local tool is
`connectrpc.com/connect/v2/cmd/protoc-gen-connect-go`. The downloaded
module and manifest match the [Go checksum database](https://sum.golang.org/lookup/connectrpc.com/connect/v2@v2.0.1).

npm metadata checked from 01:35:06 to 01:39:48. [package-lock.json](../../package-lock.json)
records the registry URL, exact resolution and SHA-512 integrity per tarball.
The locked direct dependencies include [Protobuf-ES](https://github.com/bufbuild/protobuf-es)
and its local generator 2.17.0 (runtime Apache-2.0 AND BSD-3-Clause,
generator Apache-2.0, Node >=22), TypeScript 6.0.3
(Apache-2.0), Node types 24.10.1 (MIT) and Vitest 5.1.2 (MIT, Node
^22.12.0, ^24.0.0 or >=26). TypeScript generation covers Protobuf-ES
messages and types only. The lock hash makes updates explicit.

## OctoBus license and distribution

[OctoBus v0.11.0](https://github.com/chaitin/OctoBus/releases/tag/v0.11.0)
is commit `4ad0b63ce92f569eff89fb2f35d1ee6f2620fdbc`, GPLv3, Go >=1.26.1.
The locally invoked [npm launcher](https://registry.npmjs.org/@chaitin-ai/octobus/0.11.0)
requires Node >=20. Its locked darwin-arm64 package reports v0.11.0,
commit 4ad0b63. Use this separate process for local checks.

The [SDK package](https://registry.npmjs.org/@chaitin-ai/octobus-sdk/0.6.2)
requires Node >=20. At 01:37:18 the archive was available. Its SHA-512 matched
`sha512-JKb6eAOh/8Sl0YpK8Gl9sYaKY5vbNl+CUmk6JlzHRY5gXdFqRwinTU59I/TV06gFfvdcyt6YuzZVMgueQfTIug==`.
The packaged license matches the [SDK's LGPLv3 text](https://github.com/chaitin/OctoBus/blob/v0.11.0/sdk/LICENSE)
byte for byte and the manifest specifies LGPL-3.0-only. Allow local use
of the unmodified, replaceable dependency subject to [THIRD_PARTY_NOTICES](../../THIRD_PARTY_NOTICES).
No bundling, redistribution or change to the root license is approved.

At 01:41:46 the GHCR tag list contained only floating tags. Both
`v0.11.0` and `0.11.0` returned `MANIFEST_UNKNOWN`. The
[pinned release workflow](https://github.com/chaitin/OctoBus/blob/v0.11.0/.github/workflows/docker.yml)
publishes to Docker Hub by default. No daemon image is approved.

## Scheduler decision

[agent-compose v2612.4.0](https://github.com/chaitin/agent-compose/releases/tag/v2612.4.0),
commit `695f21954d17640c8883d11f62249a3b1ecc4ea4`, AGPLv3, Go >=1.26.2,
has source archive hash `cd953bbbc15253e69a17b30bacda1be55aeb0ba44565147275bbe75de1011608`.
The smoke test runs in a disposable extraction. It uses the upstream
[public-service fixture](https://github.com/chaitin/agent-compose/blob/v2612.4.0/pkg/agentcompose/app/run_log_public_e2e_test.go)
and adds a test file without changing upstream sources. The service graph,
HTTP routes, JavaScript engine, command audit and SQLite run store are real.
The guest simulates printf output and agent responses. A loopback server
rejects all model requests and stores only a count.

Observed at 01:44:17 with a manually invoked 60,000 ms interval callback.

| Branch | Command cells | Child Agent Runs | Model request delta |
| --- | --- | --- | --- |
| scheduler.llm positive control | — | — | 1 rejected |
| Empty | 1 | 0 | 0 |
| One synthetic item | 1 | 1 successful | 0 |

The empty branch also rejects LLM and Agent events and verifies the linked
cell log. This proves the native service contract. Real wall-clock firing,
guest execution and provider integration remain unverified. Keep the
external launcher/systemd fallback for Task 12 unless the native path
repeats these checks with a real sandbox and timer before integration.
No provider access is required or authorized by this test.

## MediaMTX and image gate

[MediaMTX v1.22.1](https://github.com/bluenviron/mediamtx/releases/tag/v1.22.1)
at [release commit](https://github.com/bluenviron/mediamtx/actions/runs/47064970680)
`1ac538a05a29c3050c46f159c56f1dbf57bfbb25` is MIT and builds with Go
>=1.27.0. At 01:42:37 the prebuilt Linux arm64 tarball matched the
[official checksum file](https://github.com/bluenviron/mediamtx/releases/download/v1.22.1/checksums.sha256)
with `8e87db9faa4f875a1edbae708cfc817ded30ea24a0a249a7f30ae46015d53bf7`.
This digest applies only to the tarball. No container image was consumed.

At 01:39:01 the Docker registry inspection started and returned the following.

```text
ERROR: failed to do request: Head "https://registry-1.docker.io/v2/bluenviron/mediamtx/manifests/1.22.1": dial tcp [2a03:2880:f127:283:face:b00c:0:25de]:443: i/o timeout
ERROR: failed to do request: Head "https://registry-1.docker.io/v2/chaitin/octobus/manifests/v0.11.0": dial tcp [2a03:2880:f127:283:face:b00c:0:25de]:443: i/o timeout
```

Task 11 must verify each official index and Linux arm64 child manifest,
record the immutable digests and change the image gate before any image
use. The local Go and Node checks can proceed independently.

## Offline fallback: pinned archive build (lab, appended 2026-12-17 UTC)

The registry inspection above never completed and no registry is
reachable from this host, so official image digests remain unverified
and `make check-images` stays red. The Docker lab still needs a
MediaMTX image; the decision is to build one locally from the locked
upstream tarball and never consume any image by tag.

- Archive: `.reprobe/mediamtx_v1.22.1_linux_arm64.tar.gz`, sha256
  `8e87db9faa4f875a1edbae708cfc817ded30ea24a0a249a7f30ae46015d53bf7`
  (matches the official checksums file, see above).
- Image: `reprobe-lab/mediamtx:1.22.1-pinned`, built by
  `deploy/lab/rebuild-mediamtx.sh` on top of the locally present
  `arm64v8/ubuntu:22.04` base with `--network=none` (no registry, no
  apt, no network access). The Dockerfile installs the tarball binary
  at `/usr/local/bin/mediamtx`, ships the upstream `mediamtx.yml`,
  exposes 8554 and labels the image with the archive sha256
  (`reprobe.archive-sha256`). The script verifies the archive digest
  on every run and skips the build when an image with the matching
  label and entrypoint already exists; `--force` rebuilds. Registry
  digests remain deferred: the image gate stays red until verified
  platform digests replace the block.
- Static track: every lab MediaMTX target serves a fixed `/stream`
  path through the `alwaysAvailable` mode — with no publisher
  connected, mediamtx plays its built-in offline H264 segment on
  repeat, so an authorized DESCRIBE stably returns `200` + parseable
  SDP (H264/90000) instead of `404`. Recorded-playback sources and
  pre-publishing containers were rejected after testing: no local
  image provides ffmpeg, and the spec mandates a static H264 track
  without a fake publisher.
- Digest contract: mediamtx v1.22.1 (gortsplib) sends `nonce=""` in
  its RTSP Digest challenge and rejects RFC-compliant client digest
  responses, while the probe implements RFC 7616 strictly and refuses
  empty nonces. `rtsp-weak`/`rtsp-fixed` therefore run a
  digest-terminating front (`deploy/lab/rtsp-digest-front.py`,
  Python stdlib only) that presents a non-empty-nonce challenge
  (realm `ipcam`, matching mediamtx), validates credentials locally —
  rejected requests never reach MediaMTX (spec 9.1) — and relays
  authorized DESCRIBE to a shared anonymous MediaMTX backend for the
  real SDP.
- Observed matrix (2026-12-17 UTC, via `deploy/lab/verify-rtsp.sh`,
  raw DESCRIBE probes from inside the lab network): rtsp-weak
  anonymous `401` + Digest challenge; historical creds `200` + SDP;
  wrong password `401`; rtsp-fixed historical creds `401`;
  rtsp-noauth anonymous `200` + SDP; rtsp-blackhole accepts TCP and
  stays silent. All six probes pass.
- Isolation: the compose file declares an `internal: true` bridge with
  no published ports; services run with read-only root filesystems,
  dropped capabilities, no-new-privileges and non-root users.
  Credentials are fake test-only values injected via environment
  variables with `${VAR:-default}` placeholders; no secret is
  hardcoded in the compose file or committed configs.
