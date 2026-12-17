# deploy/lab — offline RTSP repro lab

Docker Compose lab reproducing the spec-10 RTSP target matrix for the
reprobe retest workflow. Fully offline: the MediaMTX image is rebuilt
from the locked upstream archive, and all services sit on an internal
bridge network with no published ports.

## Services (internal bridge `lab`, no host exposure, no egress)

| Service | Behavior | Expected verdict |
| --- | --- | --- |
| `rtsp-weak` | anonymous -> 401 + Digest challenge; historical weak credential -> 200 + parseable SDP; any other password -> 401 | `confirmed` |
| `rtsp-fixed` | anonymous -> 401; historical credential also -> 401 (deliberately rotated password) | `fixed` |
| `rtsp-noauth` | anonymous DESCRIBE -> 200 + parseable SDP | `unauthorized` |
| `rtsp-blackhole` | accepts TCP on 8554, never sends a byte back (deadline probe) | `inconclusive` |
| `mtx-backend` | lab infrastructure, not a probe target: anonymous MediaMTX that supplies the real alwaysAvailable SDP to the digest fronts | — |

All probe targets serve the fixed path `/stream` on port 8554.
`rtsp-blackhole` additionally answers to the network alias `blackhole`.

## Static track

Every MediaMTX target uses the `alwaysAvailable` mode on `/stream`:
with no publisher connected, mediamtx plays its built-in offline H264
segment on repeat, so an authorized DESCRIBE stably returns
`200` + parseable SDP instead of `404`. This is the spec-10 static H264
track. It was chosen over the alternatives because it needs no
publisher, no recording, no ffmpeg and no extra container: a recorded
playback source would require pre-recorded segments (nothing on this
host can produce them — no ffmpeg in any local image), and a
pre-publishing container would add a fake source that spec 10 does not
call for. Configured in `mediamtx/noauth.yml` under `paths.stream`.

## Digest auth and the gortsplib nonce quirk

mediamtx v1.22.1 (gortsplib) sends `nonce=""` in its RTSP Digest
challenge and rejects RFC-compliant client digest responses (all
standard response variants were tried and returned 401). The probe
service, however, implements RFC 7616 strictly and refuses to send
credentials against an empty nonce. A raw MediaMTX digest target would
therefore make the `confirmed` scenario unreachable.

`rtsp-weak` and `rtsp-fixed` run a digest-terminating front
(`rtsp-digest-front.py`, Python stdlib only, no dependencies) that:

- presents the probe with a proper Digest challenge (fixed non-empty
  nonce, realm `ipcam` to match mediamtx),
- validates the digest response locally against the configured
  credential,
- relays authorized DESCRIBE requests to `mtx-backend` so the probe
  receives MediaMTX's real alwaysAvailable SDP,
- never forwards anonymous or failed-auth requests to MediaMTX
  (spec 9.1 zero-request invariant on rejection paths).

The blackhole uses BusyBox `nc -e` with a `cat` helper: each accepted
connection is held open in total silence, and `nc` re-listens as soon
as the client disconnects.

## Build and run

```sh
deploy/lab/rebuild-mediamtx.sh            # offline pinned image build (idempotent)
docker compose -f deploy/lab/compose.yaml up -d --wait
deploy/lab/verify-rtsp.sh                 # probes the matrix from inside the network
docker compose -f deploy/lab/compose.yaml down
```

`rebuild-mediamtx.sh` verifies the archive sha256
(`8e87db9faa4f875a1edbae708cfc817ded30ea24a0a249a7f30ae46015d53bf7`),
builds with `--network=none` and labels the image with the archive
digest. Re-running it is a no-op once the pinned image exists; use
`--force` to rebuild.

## Verification

`verify-rtsp.sh` sends raw RTSP DESCRIBE requests from a throwaway
container on the lab network (bash `/dev/tcp` + md5sum, no extra
tools). Observed matrix on this host:

```
PASS rtsp-weak anonymous -> 401 + Digest challenge
PASS rtsp-weak historical creds -> 200 + parseable SDP
PASS rtsp-weak wrong password -> 401
PASS rtsp-fixed historical creds -> 401
PASS rtsp-noauth anonymous -> 200 + parseable SDP
PASS rtsp-blackhole accepts TCP then stays silent
summary: pass=6 fail=0
```

## Credentials

Fake, test-only values (spec 8.2; never production credentials). Defaults:

- rtsp-weak historical weak credential: `admin` / `admin123`
- rtsp-fixed rotated credential: `admin` / `replaced-weak-pw-2026`

Override with the `MEDIAMTX_WEAK_USER`, `MEDIAMTX_WEAK_PASS`,
`MEDIAMTX_FIXED_USER` and `MEDIAMTX_FIXED_PASS` environment variables.
They reach the front containers as environment variables only; no
credential is hardcoded in `compose.yaml` or in any file committed to
Git.
