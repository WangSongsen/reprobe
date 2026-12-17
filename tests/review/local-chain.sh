#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."

export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
archive=${AGENT_COMPOSE_ARCHIVE:-.reprobe/agent-compose-v2612.4.0.tgz}
sha=cd953bbbc15253e69a17b30bacda1be55aeb0ba44565147275bbe75de1011608
[[ $(shasum -a 256 < "$archive" | cut -d' ' -f1) == "$sha" ]] || { echo 'FAIL: upstream archive checksum' >&2; exit 1; }

scratch=$(mktemp -d /tmp/reprobe-review-chain.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
tar xzf "$archive" -C "$scratch" --strip-components 1
cp tests/review/local_chain_test.go.in "$scratch/pkg/agentcompose/app/reprobe_review_test.go"
cp tests/review/scheduler.js "$scratch/pkg/agentcompose/app/reprobe_review_scheduler.js"
(
  cd -- "$scratch"
  go test -mod=readonly -c -o "$scratch/review.test" ./pkg/agentcompose/app
  chmod u+x "$scratch/review.test"
)
run=("$scratch/review.test" -test.run '^TestReprobeReviewChain$' -test.v -test.timeout=25s)
case "${1:-all}:$#" in
  all:0)
    deploy/octobus-review/with-daemon.sh "${run[@]}" --case=clean
    deploy/octobus-review/with-daemon.sh --tamper=evidence "${run[@]}" --case=tampered
    env -u REPROBE_REVIEW_ADDR -u REPROBE_REVIEW_TOKEN_FILE "${run[@]}" --case=empty
    env -u REPROBE_REVIEW_ADDR -u REPROBE_REVIEW_TOKEN_FILE "${run[@]}" --case=bad-status
    ;;
  clean:1) deploy/octobus-review/with-daemon.sh "${run[@]}" --case=clean ;;
  bad-status:1) env -u REPROBE_REVIEW_ADDR -u REPROBE_REVIEW_TOKEN_FILE "${run[@]}" --case=bad-status ;;
  *) echo 'usage: bash tests/review/local-chain.sh [clean|bad-status]' >&2; exit 2 ;;
esac
