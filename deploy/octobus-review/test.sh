#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$here/with-daemon.sh" node "$here/gateway-test.mjs"
"$here/with-daemon.sh" --tamper=evidence node "$here/gateway-test.mjs" tampered
"$here/with-daemon.sh" --tamper=rules node "$here/gateway-test.mjs" tampered
