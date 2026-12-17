#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# An inherited NODE_OPTIONS would make the daemon's Node runtime fail to start.
NODE_OPTIONS=--reprobe-invalid-node-option OCTOBUS_ADMIN_TOKEN=outside-test-token \
  "$here/with-daemon.sh" env -u NODE_OPTIONS node "$here/gateway-test.mjs"
"$here/with-daemon.sh" --tamper=evidence node "$here/gateway-test.mjs" tampered
"$here/with-daemon.sh" --tamper=rules node "$here/gateway-test.mjs" tampered
