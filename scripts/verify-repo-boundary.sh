#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

expected_origin='https://github.com/WangSongsen/reprobe.git'
expected_branch='codex/reprobe-implementation'
expected_module='github.com/WangSongsen/reprobe'
initial_commit='312697a91b9cc366374a7efbf25e526321f2beb7141e3f82b4481c4816581c3b'

failed=0
fail() {
    printf 'FAIL: %s\n' "$1" >&2
    failed=1
}

if [[ ! -f go.mod ]]; then
    fail "missing go.mod (expected module $expected_module)"
elif ! module=$(GOWORK=off go list -m) || [[ "$module" != "$expected_module" ]]; then
    fail "go list -m must report $expected_module"
fi

if ! origin=$(git remote get-url --all origin) || [[ "$origin" != "$expected_origin" ]]; then
    fail "origin must be $expected_origin"
fi

if ! push_origin=$(git remote get-url --push --all origin) || [[ "$push_origin" != "$expected_origin" ]]; then
    fail "origin push URL must be $expected_origin"
fi

if ! branch=$(git branch --show-current) || [[ "$branch" != "$expected_branch" ]]; then
    fail "current branch must be $expected_branch"
fi

if ! git merge-base --is-ancestor "$initial_commit" HEAD; then
    fail "the verified initial commit must be an ancestor of HEAD"
fi

ignored_paths=(
    docs/exam/draft.md
    docs/superpowers/plan.md
    .superpowers/sdd/ledger.md
    artifacts/run/report.json
    tasks/task.json
    tasks/pending/task.json
    tasks/running/task.json
    tasks/completed/task.json
    tasks/failed/task.json
    tasks/.state/lease.json
    state/lease.json
    runtime/tasks/task.json
    .reprobe/lease.json
    .env
    .env.local
    .envrc
    service/.env.production
    keys/private.pem
    keys/private.key
    keys/private.p12
    keys/private.pfx
    keys/id_ed25519
    secrets/local.json
    service/secrets/local.json
    .secrets/credentials.json
)
for path in "${ignored_paths[@]}"; do
    # Verbose output includes negated rules, which start with ! after the line number.
    if ! ignore_match=$(git check-ignore --verbose --no-index -- "$path") ||
        [[ ! "$ignore_match" =~ ^\.gitignore:[0-9]+:[^!] ]]; then
        fail "path must be ignored by the root .gitignore: $path"
    fi
done

for path in .env.example tasks/examples/retest-task.example.json; do
    if git check-ignore --no-index -q -- "$path"; then
        fail "path must remain eligible for tracking: $path"
    elif [[ $? -ne 1 ]]; then
        fail "could not check whether path is eligible for tracking: $path"
    fi
done

if ! ignored_index=$(git ls-files --cached --ignored --exclude-per-directory=.gitignore); then
    fail "could not check the index for ignored files"
elif [[ -n "$ignored_index" ]]; then
    fail "the index contains files covered by .gitignore"
fi

if (( failed )); then
    exit 1
fi
printf 'PASS: repository boundary\n'
