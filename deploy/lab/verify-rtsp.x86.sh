#!/usr/bin/env bash
#
# End-to-end probe of the RTSP repro lab (deploy/lab/compose.yaml).
# Probes send raw RTSP DESCRIBE requests over /dev/tcp from a
# throwaway container attached to the internal lab network, and check
# the spec-10 behavior matrix. Exit code is 0 only when every probe
# passes.
#
# Usage:
#   deploy/lab/verify-rtsp.sh
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NETWORK="reprobe-lab_lab"        # compose name: reprobe-lab + network lab
RUNNER="docker.1ms.run/library/ubuntu:22.04"    # bash + md5sum, present locally

WEAK_USER="${MEDIAMTX_WEAK_USER:-admin}"
WEAK_PASS="${MEDIAMTX_WEAK_PASS:-admin123}"

echo "== waiting for lab containers"
for svc in rtsp-weak rtsp-fixed rtsp-noauth rtsp-blackhole; do
  ok=0
  for _ in $(seq 1 15); do
    state="$(docker inspect --format '{{.State.Status}}' "reprobe-lab-${svc}-1" 2>/dev/null || true)"
    [[ "$state" == "running" ]] && { ok=1; break; }
    sleep 2
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "error: container reprobe-lab-${svc}-1 is not running" >&2
    echo "       start the lab first: docker compose -f deploy/lab/compose.yaml up -d --wait" >&2
    exit 1
  fi
done
sleep 3

echo "== probing lab (network=${NETWORK}, weak creds from MEDIAMTX_WEAK_* or defaults)"
docker run --rm -i --network "${NETWORK}" "${RUNNER}" bash -s -- \
  "${WEAK_USER}" "${WEAK_PASS}" <<'INNER_EOF'
set -uo pipefail
WEAK_USER="$1"
WEAK_PASS="$2"
WRONG_PASS="wrong-pass-$$"
PASS=0
FAILN=0

md5() { printf '%s' "$1" | md5sum | cut -d' ' -f1; }

# make_digest <user> <pass> <uri> <challenge>
# Builds the Authorization value for a Digest challenge (RFC 2069,
# with qop support). Prints empty string on parse failure.
make_digest() {
  local user="$1" pass="$2" uri="$3" challenge="$4"
  local realm nonce qop
  realm="$(sed -n 's/.*realm="\([^"]*\)".*/\1/p' <<<"$challenge")"
  nonce="$(sed -n 's/.*nonce="\([^"]*\)".*/\1/p' <<<"$challenge")"
  qop="$(sed -n 's/.*qop="\([^"]*\)".*/\1/p' <<<"$challenge")"
  # mediamtx/gortsplib challenges carry an empty nonce (stateless
  # digest); an empty nonce is valid and must be included as-is.
  [[ -n "$realm" ]] || return 1
  local ha1 ha2
  ha1="$(md5 "${user}:${realm}:${pass}")"
  ha2="$(md5 "DESCRIBE:${uri}")"
  if [[ -n "$qop" ]]; then
    local cnonce="c1a2b3c4d5e6" nc="00000001"
    echo "username=\"${user}\", realm=\"${realm}\", nonce=\"${nonce}\", uri=\"${uri}\", qop=${qop}, nc=${nc}, cnonce=\"${cnonce}\", response=\"$(md5 "${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}")\""
  else
    echo "username=\"${user}\", realm=\"${realm}\", nonce=\"${nonce}\", uri=\"${uri}\", response=\"$(md5 "${ha1}:${nonce}:${ha2}")\""
  fi
}

# describe <host> <port> <path> [<user> <pass>]
# Sends an anonymous DESCRIBE first; on a 401 + Digest challenge with
# credentials provided, retries once with Authorization.
# Output: status=<code> sdp=<0|1> challenge=<0|1>
describe() {
  local host="$1" port="$2" path="$3" user="${4:-}" pass="${5:-}"
  local uri="rtsp://${host}:${port}${path}"
  exec 3<>"/dev/tcp/${host}/${port}" 2>/dev/null || {
    echo "status=CONNECT_FAIL sdp=0 challenge=0"
    return
  }
  local status="" cl=0 body="" chal_seen=0 auth="" attempt
  for attempt in 1 2; do
    if [[ -n "$auth" ]]; then
      printf 'DESCRIBE %s RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\nAuthorization: Digest %s\r\n\r\n' "$uri" "$auth" >&3
    else
      printf 'DESCRIBE %s RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n' "$uri" >&3
    fi
    status=""
    IFS= read -r -t 5 status <&3 || { status="NO_RESPONSE"; break; }
    status="${status%$'\r'}"
    cl=0
    local line ww=""
    while IFS= read -r -t 5 line <&3; do
      line="${line%$'\r'}"
      [[ -z "$line" ]] && break
      case "$line" in
        [Cc]ontent-[Ll]ength:*) cl="${line#*: }" ;;
        [Ww][Ww][Ww]-[Aa]uthenticate:*) ww="${line#*: }" ;;
      esac
    done
    if [[ "$status" == *" 401"* || "$status" == *" 401" ]]; then
      [[ "$ww" == Digest* ]] && chal_seen=1
      if [[ -n "$user" && "$chal_seen" -eq 1 && -z "$auth" ]]; then
        auth="$(make_digest "$user" "$pass" "$uri" "$ww")" || break
        [[ -n "$auth" ]] && continue
      fi
      break
    fi
    break
  done
  if [[ "$cl" =~ ^[0-9]+$ ]] && (( cl > 0 )); then
    body="$(head -c "$cl" <&3 2>/dev/null || true)"
  fi
  exec 3>&-
  local code="${status#RTSP/1.0 }"
  code="${code%% *}"
  local sdp=0
  [[ "$body" == *"v=0"* ]] && sdp=1
  echo "status=${code} sdp=${sdp} challenge=${chal_seen}"
}

# blackhole: connect, send DESCRIBE, expect total silence.
# Output: connect=<0|1> silence=<0|1>
blackhole() {
  exec 3<>"/dev/tcp/rtsp-blackhole/8554" 2>/dev/null || {
    echo "connect=0 silence=0"
    return
  }
  printf 'DESCRIBE rtsp://rtsp-blackhole:8554/stream RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n' >&3
  if IFS= read -r -t 3 line <&3; then
    echo "connect=1 silence=0 data=${line:0:24}"
  else
    echo "connect=1 silence=1"
  fi
  exec 3>&-
}

check() {
  local name="$1" got="$2" want="$3"
  if [[ "$got" == "$want" ]]; then
    echo "PASS ${name} (${got})"
    PASS=$((PASS + 1))
  else
    echo "FAIL ${name}: got '${got}', want '${want}'"
    FAILN=$((FAILN + 1))
  fi
}

R1="$(describe rtsp-weak 8554 /stream)"
check "rtsp-weak anonymous -> 401 + Digest challenge" "$R1" "status=401 sdp=0 challenge=1"

R2="$(describe rtsp-weak 8554 /stream "$WEAK_USER" "$WEAK_PASS")"
check "rtsp-weak historical creds -> 200 + parseable SDP" "$R2" "status=200 sdp=1 challenge=1"

R3="$(describe rtsp-weak 8554 /stream "$WEAK_USER" "$WRONG_PASS")"
check "rtsp-weak wrong password -> 401" "$R3" "status=401 sdp=0 challenge=1"

R4="$(describe rtsp-fixed 8554 /stream "$WEAK_USER" "$WEAK_PASS")"
check "rtsp-fixed historical creds -> 401" "$R4" "status=401 sdp=0 challenge=1"

R5="$(describe rtsp-noauth 8554 /stream)"
check "rtsp-noauth anonymous -> 200 + parseable SDP" "$R5" "status=200 sdp=1 challenge=0"

B="$(blackhole)"
check "rtsp-blackhole accepts TCP then stays silent" "$B" "connect=1 silence=1"

echo "summary: pass=${PASS} fail=${FAILN}"
exit "$FAILN"
INNER_EOF
