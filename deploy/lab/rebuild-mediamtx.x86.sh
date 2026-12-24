#!/usr/bin/env bash
#
# Deterministic offline rebuild of the pinned MediaMTX lab image.
#
# Verifies the locked upstream archive, extracts it into a throwaway build
# context and builds reprobe-lab/mediamtx:1.22.1-pinned-amd64 on top of the
# locally present ubuntu:22.04 base image. The build runs with
# --network=none: no registry, no apt and no other network access is used.
#
# Idempotent: if the image already exists and carries the archive-sha256
# label plus the expected entrypoint, the build is skipped. Use --force to
# rebuild anyway.
#
# Usage:
#   deploy/lab/rebuild-mediamtx.sh [--force]
#
# Environment:
#   MEDIAMTX_ARCHIVE  archive path, default
#                     .reprobe/mediamtx_v1.22.1_linux_amd64.tar.gz
#
set -euo pipefail

ARCHIVE_SHA256="654fefeaefacec7af6b439ab918cddef24189111a50a6df23ee29aa0c0c31d13"
MEDIAMTX_VERSION="1.22.1"
IMAGE="reprobe-lab/mediamtx:1.22.1-pinned-amd64"
BASE_IMAGE="docker.1ms.run/library/ubuntu:22.04"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ARCHIVE="${MEDIAMTX_ARCHIVE:-.reprobe/mediamtx_v1.22.1_linux_amd64.tar.gz}"
case "${ARCHIVE}" in
  /*) ARCHIVE_ABS="${ARCHIVE}" ;;
  *)  ARCHIVE_ABS="${REPO_ROOT}/${ARCHIVE}" ;;
esac

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
elif [[ -n "${1:-}" ]]; then
  echo "usage: $0 [--force]" >&2
  exit 2
fi

if [[ ! -f "${ARCHIVE_ABS}" ]]; then
  echo "error: archive not found: ${ARCHIVE_ABS}" >&2
  exit 1
fi

echo "== verify archive sha256"
ACTUAL="$(shasum -a 256 "${ARCHIVE_ABS}" | awk '{print $1}')"
if [[ "${ACTUAL}" != "${ARCHIVE_SHA256}" ]]; then
  echo "error: sha256 mismatch" >&2
  echo "  expected: ${ARCHIVE_SHA256}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

if [[ "${FORCE}" -eq 0 ]] && docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  echo "== image ${IMAGE} exists, verifying pin"
  LABEL="$(docker image inspect "${IMAGE}" \
    --format '{{index .Config.Labels "reprobe.archive-sha256"}}' 2>/dev/null || true)"
  ENTRYPOINT="$(docker image inspect "${IMAGE}" --format '{{json .Config.Entrypoint}}')"
  if [[ "${LABEL}" == "${ARCHIVE_SHA256}" && "${ENTRYPOINT}" == '["mediamtx"]' ]]; then
    echo "== pin matches, nothing to build"
    exit 0
  fi
  echo "error: existing image is not pinned to this archive" >&2
  echo "  label:      ${LABEL:-<missing>}" >&2
  echo "  entrypoint: ${ENTRYPOINT}" >&2
  echo "  re-run with --force to rebuild" >&2
  exit 1
fi

if ! docker image inspect "${BASE_IMAGE}" >/dev/null 2>&1; then
  echo "error: base image ${BASE_IMAGE} is not present locally and the registry is unreachable" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mediamtx-build.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "== extract archive into build context"
tar -xzf "${ARCHIVE_ABS}" -C "${TMP_DIR}"

cat > "${TMP_DIR}/Dockerfile" <<'EOF'
FROM ubuntu:22.04
# Offline build from the locked upstream tarball (docs/adr/0002).
# The build runs with --network=none; no step may touch the network.
COPY mediamtx /usr/local/bin/mediamtx
COPY mediamtx.yml /etc/mediamtx.yml
RUN chmod 0755 /usr/local/bin/mediamtx \
 && chmod 0644 /etc/mediamtx.yml
EXPOSE 8554
LABEL reprobe.archive-sha256="654fefeaefacec7af6b439ab918cddef24189111a50a6df23ee29aa0c0c31d13"
LABEL reprobe.mediamtx-version="1.22.1"
ENTRYPOINT ["mediamtx"]
EOF

echo "== build ${IMAGE} (network=none)"
DOCKER_BUILDKIT=0 docker build --network=none -t "${IMAGE}" "${TMP_DIR}"

echo "== verify result"
docker image inspect "${IMAGE}" \
  --format 'image={{.Id}} size={{.Size}} entrypoint={{json .Config.Entrypoint}}'
echo "done: ${IMAGE}"
