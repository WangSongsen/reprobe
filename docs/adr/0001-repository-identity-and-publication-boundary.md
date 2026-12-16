# ADR 0001 — Repository identity and publication boundary

Accepted on 2026-12-16.

## Repository identity

Use `https://github.com/WangSongsen/reprobe.git` for origin and
`github.com/WangSongsen/reprobe` for the Go module and Proto Go package
prefix. The Git object format is SHA-256. The remote default branch is
`study`, with the verified initial Unlicense commit
`312697a91b9cc366374a7efbf25e526321f2beb7141e3f82b4481c4816581c3b`.
Work on `codex/reprobe-implementation` with that commit as an ancestor.
Revalidate remote HEAD and `refs/heads/study` before implementation. If
either has moved, review the changed history before continuing.

## Publication boundary

Keep `docs/exam/`, `docs/superpowers/`, and `.superpowers/` private.
Publish curated documentation through `docs/` and `docs/adr/`.
Store local task state under `tasks/`, `.reprobe/`, `state/`, or
`runtime/` and generated run data under `artifacts/`. Keep runtime data,
environment overrides, private keys, and credential files out of Git.
Reserve `.env.example` and `tasks/examples/` for examples with
placeholders or references.

Run `bash scripts/verify-repo-boundary.sh` to check the repository
identity, ancestry, ignore rules, and eligible example paths.

## Secret gate

Use [Gitleaks v8.24.2](https://github.com/gitleaks/gitleaks/releases/tag/v8.24.2)
with the default rule set. Verify the release archive against the
[upstream SHA-256 manifest](https://github.com/gitleaks/gitleaks/releases/download/v8.24.2/gitleaks_8.24.2_checksums.txt)
before extracting the executable. The macOS arm64 archive used to verify
this decision is `gitleaks_8.24.2_darwin_arm64.tar.gz`. Its published
SHA-256 is `90d13686937ac7429b97a3acbf1e1d0ce90d92ae2d0cf46a690bd8ae5230bea0`.

Run `bash scripts/pre-commit-gitleaks.sh` against staged changes before
committing. It requires the pinned version and uses the redacted staged
scan from the [upstream hook](https://github.com/gitleaks/gitleaks/blob/v8.24.2/.pre-commit-hooks.yaml).
Use `gitleaks dir --config .gitleaks.toml --no-banner .` for the
full directory scan.
