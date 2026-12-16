#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
export GOTOOLCHAIN=local GOWORK=off
archive=${AGENT_COMPOSE_ARCHIVE:-.reprobe/agent-compose-v2612.4.0.tgz}
sha=cd953bbbc15253e69a17b30bacda1be55aeb0ba44565147275bbe75de1011608
[[ $(shasum -a 256 "$archive" | cut -d' ' -f1) == "$sha" ]] || { echo 'FAIL: upstream archive checksum' >&2; exit 1; }
tmp=$(mktemp -d)
cleanup() {
    if [[ -n ${pid:-} ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
[[ -s tests/upstream/fail-on-call-model-server.mjs ]] || { echo 'FAIL: model counter missing' >&2; exit 1; }
node tests/upstream/fail-on-call-model-server.mjs > "$tmp/url" &
pid=$!
for ((i=0; i<100; i++)); do
    [[ -s "$tmp/url" ]] && break
    sleep 0.05
done
read -r endpoint < "$tmp/url"
[[ "$endpoint" =~ ^http://127\.0\.0\.1:[0-9]+$ ]]
export REPROBE_MODEL_ENDPOINT="$endpoint"
tar xzf "$archive" -C "$tmp" --strip-components 1
app="$tmp/pkg/agentcompose/app"
cp tests/upstream/scheduler_test.go.in "$app/reprobe_test.go"
cd "$tmp"
go test -mod=readonly -count=1 -timeout=150s -v ./pkg/agentcompose/app -run '^TestReprobeScheduler$'
