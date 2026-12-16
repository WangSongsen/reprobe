#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/reprobe-boundary-test.XXXXXXXX")
trap 'rm -rf -- "$fixture"' EXIT

export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null

# Fetch the verified base from the local checkout. The fixture never contacts origin.
git init --quiet --template= --object-format=sha256 \
    --initial-branch=codex/reprobe-implementation "$fixture"
git -C "$fixture" fetch --quiet --no-tags --depth=1 "$repo_root" \
    312697a91b9cc366374a7efbf25e526321f2beb7141e3f82b4481c4816581c3b
git -C "$fixture" update-ref HEAD FETCH_HEAD
git -C "$fixture" read-tree HEAD
git -C "$fixture" remote add origin https://github.com/WangSongsen/reprobe.git

mkdir -p "$fixture/scripts" "$fixture/.git/info"
cp "$repo_root/.gitignore" "$repo_root/go.mod" "$fixture/"
cp "$repo_root/scripts/verify-repo-boundary.sh" "$fixture/scripts/"

gate="$fixture/scripts/verify-repo-boundary.sh"
bash "$gate"

failed=0
expect_rejection() {
    local name=$1 diagnostic=$2
    local output status=0

    output=$(bash "$gate" 2>&1) || status=$?
    if [[ "$status" -eq 1 && "$output" == *"$diagnostic"* ]]; then
        printf 'PASS: %s\n' "$name"
    else
        printf 'FAIL: %s (exit %s)\n%s\n' "$name" "$status" "$output" >&2
        failed=1
    fi
}

git -C "$fixture" config remote.origin.pushurl https://example.invalid/unrelated/reprobe.git
expect_rejection 'rejects a different origin push URL' 'origin push URL must be'
git -C "$fixture" config --unset remote.origin.pushurl

# Preserve the effective ignore status while removing the portable rule.
sed '\|^/docs/exam/$|d' "$repo_root/.gitignore" > "$fixture/.gitignore"
printf '/docs/exam/\n' > "$fixture/.git/info/exclude"
git -C "$fixture" check-ignore -q -- docs/exam/draft.md
expect_rejection 'rejects a local exclude for a protected path' \
    'path must be ignored by the root .gitignore: docs/exam/draft.md'

# Each approved state must be protected by the portable root rule, even
# when a local exclude would otherwise keep that state effectively ignored.
for state in inbox processing done failed; do
    sed '\|^/tasks/\*$|d' "$repo_root/.gitignore" > "$fixture/.gitignore"
    printf '/tasks/task.json\n/tasks/.state/\n/tasks/pending/\n/tasks/running/\n/tasks/completed/\n' >> "$fixture/.gitignore"
    for other in inbox processing done failed; do
        if [[ "$other" != "$state" ]]; then
            printf '/tasks/%s/\n' "$other" >> "$fixture/.gitignore"
        fi
    done
    printf '/tasks/%s/\n' "$state" > "$fixture/.git/info/exclude"
    git -C "$fixture" check-ignore -q -- "tasks/$state/task.json"
    expect_rejection "rejects a local exclude for tasks/$state" \
        "path must be ignored by the root .gitignore: tasks/$state/task.json"
done

exit "$failed"
