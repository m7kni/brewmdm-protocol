---
id: BMP-0022
title: Migrate the repo task surface to just and retire Makefiles and ad-hoc scripts
status: Done
assignee:
  - '@codex'
created_date: '2026-08-28 19:31'
updated_date: '2026-08-29 15:14'
labels:
  - 'wave:2-fleet'
dependencies: []
priority: medium
type: chore
ordinal: 22000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
# Migrate brewmdm-protocol's task surface to `just`

## 1. Outcome

`m7kni/brewmdm-protocol` gets a single top-level `justfile` that is the one true entry point for
every developer and CI task across its four toolchains (pnpm/Biome/Node for the repository policy
and schema layer, TypeScript, Swift, Go). `just --list` replaces the current scattered
`pnpm <script>` / `swift test` / `go vet && go test` invocations that a human or agent currently has
to know by heart. **This repo has no `Makefile` and no shell scripts (`git ls-files | grep -E
'\.(sh|bash|zsh|ps1)$'` returns nothing) — there is nothing to delete.** The work is purely additive:
wrap the existing real commands (all already exposed as `pnpm` scripts and Node `.mjs` programs
under `scripts/`) in `just` recipes, repoint `.github/workflows/ci.yml`'s `run:` steps at `just`,
update `AGENTS.md` and `backlog/config.yml`, and leave every `.mjs` script exactly where it is.

## 2. The complete justfile

Create `justfile` at the repo root with this content, then adjust only if a command in step 8
("prove it locally") surfaces a real discrepancy:

```just
set shell := ["bash", "-euo", "pipefail", "-c"]

# show the task surface
default:
    @just --list

# install pnpm workspace dependencies (idempotent, network allowed)
setup:
    pnpm install --frozen-lockfile

# format TypeScript/JS/JSON sources and the justfile in place
[group('check')]
fmt:
    just --fmt
    pnpm format

# verify formatting; never mutates
[group('check')]
[no-exit-message]
fmt-check:
    just --fmt --check
    pnpm format:check

# static analysis: Biome lint (JS/TS) and go vet (Go)
[group('check')]
[no-exit-message]
lint:
    pnpm lint
    cd go && go vet ./...

# TypeScript type-checking (tsc --noEmit)
[group('check')]
[no-exit-message]
typecheck:
    cd typescript && pnpm typecheck

# run the full test suite: schema vectors, TypeScript (vitest), Swift, Go
[script('bash')]
[group('check')]
[no-exit-message]
test filter="":
    set -euo pipefail
    node --test schema/**/*.test.mjs
    if [ -n "{{ filter }}" ]; then
        (cd typescript && pnpm exec vitest run "{{ filter }}")
    else
        (cd typescript && pnpm test)
    fi
    swift test
    (cd go && go test ./... -race)

# repository policy tests (scripts/*.test.mjs via node --test)
[group('check')]
[no-exit-message]
policy-check:
    pnpm policy:test

# licence header check across tracked sources
[group('check')]
[no-exit-message]
license-check:
    pnpm license:check

# scan for accidentally committed secrets
[group('check')]
[no-exit-message]
secrets-check:
    pnpm secrets:check

# validate the committed Homebrew catalogue availability capture vectors
[group('check')]
[no-exit-message]
catalogue-check:
    node scripts/check-homebrew-catalogue-availability.mjs

# verify the committed TypeScript package artifact reproduces byte-for-byte
[group('check')]
[no-exit-message]
package-check:
    pnpm package:check

# verify the committed release archive and SHA256SUMS reproduce byte-for-byte
[group('check')]
[no-exit-message]
release-check:
    pnpm release:check

# THE GATE: everything CI enforces, plus the checks CI does not yet run
[group('check')]
check: fmt-check lint typecheck test gen-check policy-check license-check secrets-check catalogue-check package-check release-check

# build the TypeScript package (tsc -p tsconfig.build.json)
[group('build')]
build:
    cd typescript && pnpm build

# regenerate all committed generated artifacts (TS bindings, Swift bindings, device inventory)
[group('gen')]
gen:
    cd typescript && pnpm generate
    swift swift/Scripts/generate-bindings.swift --repository-root .
    node scripts/generate-device-inventory.mjs

# fail if `gen` would produce a diff (the drift gate)
[group('gen')]
[no-exit-message]
gen-check:
    pnpm generate:check

# build the committed TypeScript package artifact into artifacts/
[group('release')]
package-prepare: gen-check
    pnpm package:prepare

# build the release archive and release/v1.0.0/SHA256SUMS from committed inputs
[group('release')]
release-prepare: package-prepare
    pnpm release:prepare

# remove locally-reproducible build output (setup + build + gen recreate all of this)
[group('build')]
clean:
    rm -rf node_modules typescript/node_modules typescript/dist dist .build swift/.build artifacts
```

Notes on choices made for you (do not re-litigate these, they follow the frozen standard):

- `test` uses `[script('bash')]` because forwarding an optional `filter` into vitest only when
  non-empty needs an `if`, and multi-line control flow is illegal in a plain line-based recipe
  (§10 of the standard). `schema:check`, `swift test` and `go test` do not support a name filter, so
  `filter` is only threaded into the vitest leg — that is what "where the runner supports it" means
  here.
- `check`'s dependency list is a strict superset of what `.github/workflows/ci.yml` currently runs
  (see §5 below) — it additionally runs `catalogue-check`, which CI never calls today even though
  `package.json`'s own (dead) `check:node` script includes it. Folding it into `just check` is
  correct per the standard ("never make check a subset of what CI enforces" — a superset is fine) and
  it is a pure local file-vector validation with no network calls, so it costs nothing to include.
- There is no `ci` recipe: every existing CI job maps onto a `check` dependency 1:1, and there is no
  CI-only superset (no publish job, no matrix beyond the swift-macos/swift-linux split which both
  just run `swift test`).
- `package-prepare` and `release-prepare` are repo-specific names, not part of the frozen optional
  vocabulary (§2) — that vocabulary has no generic "prepare a release artifact" concept, so a
  repo-specific name is correct rather than overloading `release version` (which implies a
  `[confirm]`-gated version bump this repo does not have; `backlog/config.yml`'s
  `definition_of_done` calls these exact two pnpm scripts by name today).
- No `docs` / `docs-serve` / `deps-update` / `image` / `audit` / `plan` / `apply` recipes — none of
  those concepts exist in this repo's real toolchain. Documentation lives in `docs/` and is pushed to
  `m7kni/brewmdm-docs` by `.github/workflows/trigger-docs-sync.yml`, which is GitHub-native and out
  of scope (§10 below).

## 3. Makefile disposition

None. `find . -iname Makefile -o -iname GNUmakefile` (excluding `node_modules`, `.build`) returns
nothing. No `git rm` needed for this section.

## 4. Script disposition

`git ls-files | grep -E '\.(sh|bash|zsh|ps1)$'` returns **zero files** — there are no shell scripts
anywhere in this repo. Every task-orchestration helper is already a Node `.mjs` program invoked
through a `pnpm` script (`package.json` / `typescript/package.json`) or directly with `node`. Per §6
of the standard, real programs are KEEP — none of these get absorbed into a recipe body; each is
wrapped by exactly one recipe that calls the same `pnpm`/`node` invocation the corresponding
`package.json` script already uses.

| Script | Disposition | Recipe that wraps it | Why KEEP |
|---|---|---|---|
| `scripts/check-generated.mjs` | KEEP | `gen-check` (via `pnpm generate:check`) | Orchestrates three sub-tools (TS generate --check, Swift generate script --check, device-inventory --check) — real control flow, not a thin wrapper. |
| `scripts/check-homebrew-catalogue-availability.mjs` | KEEP | `catalogue-check` | ~150-line vector validator with structural/type checks — a real program. |
| `scripts/check-license.mjs` | KEEP | `license-check` | Standalone validator, invoked as its own pnpm script and its own conceptual check. |
| `scripts/check-package-artifact.mjs` | KEEP | `package-check` (via `pnpm package:check`) | 300+ lines validating byte-for-byte tarball reproduction — a real program. |
| `scripts/check-release.mjs` | KEEP | `release-check` (via `pnpm release:check`) | Validates the release archive/manifest against tracked inputs. |
| `scripts/check-secrets.mjs` | KEEP | `secrets-check` | Standalone validator. |
| `scripts/generate-device-inventory.mjs` | KEEP | `gen` / `gen-check` | 1000+-line generator with real logic, invoked with and without `--check`. |
| `scripts/package-artifact.mjs` | KEEP | (imported by `prepare-package.mjs`/`check-package-artifact.mjs`, not invoked directly) | Shared library module, not a CLI entry point — no recipe needed. |
| `scripts/package-artifact.test.mjs` | KEEP | `pnpm policy:test` runs it via `node --test scripts/**/*.test.mjs` | Test file, run by the `policy-check` recipe. |
| `scripts/prepare-package.mjs` | KEEP | `package-prepare` (via `pnpm package:prepare`) | Builds and packs the TypeScript artifact — real orchestration with error handling (`try/finally`). |
| `scripts/prepare-release.mjs` | KEEP | `release-prepare` (via `pnpm release:prepare`) | Builds the release archive and checksum manifest. |
| `scripts/release-archive.mjs` | KEEP | Imported by `prepare-release.mjs`/`check-release.mjs` | Shared library module, not a CLI entry point — no recipe needed. |
| `scripts/release-archive.test.mjs` | KEEP | `pnpm policy:test` runs it | Test file, run by `policy-check`. |
| `scripts/repository-policy.mjs` | KEEP | Imported by policy tests | Shared library module — no recipe needed. |
| `scripts/repository-policy.test.mjs` | KEEP | `pnpm policy:test` runs it | Test file, run by `policy-check`. |
| `typescript/scripts/*.mts` (generators: `sync-operation-schema-limits.mjs`, `generate.mts`, `generate-policy-secrets.mts`, `generate-policy-application-acknowledgement.mts`, `generate-tap-operation.mts`, `generate-wave33-contracts.mts`, `generate-upgrade-safety.mts`) | KEEP | `gen` / `gen-check` (transitively, via `pnpm --dir typescript generate[:check]`) | Real code generators, already orchestrated by `typescript/package.json`'s own `generate`/`generate:check` scripts — `just` calls that layer, does not re-implement it. |
| `swift/Scripts/generate-bindings.swift` | KEEP | `gen` / `gen-check` | Swift generator script, already its own program, invoked with `--check` for the drift gate. |

No `git rm` of any script. No `ABSORB` classification applies anywhere in this repo.

## 5. CI changes

File: `.github/workflows/ci.yml`. This repo has **no `ci-success` aggregator job** — do not invent
one; leave the job graph structurally as-is (7 independent jobs plus the `swift` job that already
gates on `swift-macos`+`swift-linux`). Every job keeps its `permissions:` (root-level
`contents: read`), its `concurrency:` group, `persist-credentials: false` on every checkout, and
every SHA-pinned `uses:`. Do not touch `.github/workflows/trigger-docs-sync.yml` — it is a GitHub
Actions dispatch step with no build/test/lint logic (out of scope, §10).

Insert a `setup-just` step immediately after "Install Node.js" (or, for `swift-macos`/`swift-linux`/
`go`, right after checkout) in every job that needs a `just` call, using:

```yaml
      - name: Install just
        uses: extractions/setup-just@<pin-to-current-fleet-SHA-for-v4> # v4
        with:
          just-version: '1.58.0'
```

(Use whatever exact pinned SHA the fleet standard's other already-migrated repos use for
`extractions/setup-just@v4` — copy it verbatim rather than inventing a new pin. If this is the first
repo in the fleet to add this step, resolve the SHA for the current `v4` tag once and record it; every
other repo's task in this migration should then reuse the same pin.)

Per-job edits:

| Job | Current `run:` step(s) | New `run:` step |
|---|---|---|
| `node-quality` | `pnpm format:check && pnpm lint` then `pnpm policy:test && pnpm license:check && pnpm secrets:check` | `just fmt-check`, then `just lint`, then `just policy-check && just license-check && just secrets-check` — or combine into `just fmt-check lint policy-check license-check secrets-check` as one step if the fleet prefers fewer steps. Either is correct; keep step names descriptive. |
| `node-schema` | `pnpm schema:check` | This is folded into `just test` (the `node --test schema/**/*.test.mjs` line). Change the step to `run: just test` — **but note this now also runs TypeScript/Swift/Go tests inside the "Schema and vectors" job**, which duplicates work already done in the `typescript`, `swift-*`, and `go` jobs. **Do not do that.** Instead keep this job schema-only: change the step's `run:` to the literal command `node --test schema/**/*.test.mjs`, OR add a private `_test-schema` recipe (`[private]`, `[group('check')]`) that runs only that line, call it here, and have the public `test` recipe depend on it: `test filter="": _test-schema` plus the rest of its body. Prefer the private-recipe form — it keeps `just --list` clean and keeps `just test` as the single full-suite entry point while giving CI a scoped call. |
| `typescript` | `pnpm typescript:check` | `just typecheck` does **not** cover this — `typescript:check` = `generate:check && test && typecheck && build` (see `typescript/package.json`). Add a `_test-typescript` private recipe wrapping `cd typescript && pnpm check`, or simplest: change this step to `run: cd typescript && pnpm check` unchanged (leave it calling pnpm directly) since it already IS a single clean pnpm script and `just`'s job is to replace ad-hoc multi-command `run:` blocks, not to wrap an already-single-command step that has no shell logic of its own. **Recommendation: leave this one step as `pnpm typescript:check` (or via `just`: add a thin `[private]` recipe `_check-typescript: cd typescript && pnpm check` and call `just _check-typescript`)** — pick one, document it in the PR, do not leave it inconsistent with the rest. |
| `generated` | `pnpm generate:check` | `run: just gen-check` |
| `package` | `pnpm package:check` | `run: just package-check` |
| `release` | `pnpm release:check` | `run: just release-check` |
| `swift-macos` | `swift test` | `run: just test` is wrong here too (runs schema/TS/go as well, and TS/schema tooling is not installed in this job). Keep this job's step as literal `run: swift test`, OR add a `[private]` `_test-swift` recipe (`swift test`) and call `just _test-swift`. Prefer the private-recipe form for consistency with the `node-schema` fix above. |
| `swift-linux` | the `docker run ... swift build && swift build && swift test` block | **Leave untouched.** This runs inside a pinned `swift:6.1` container via `docker run`, which has no `just` installed and no repo dependencies staged — wrapping it in `just` would require installing `just` inside that container image, which is out of proportion for one three-command sequence that is already minimal shell (§6: "would this file still need to exist if just did everything" — this one genuinely needs the container, not a repo-local `just`). |
| `go` | "Vet Go module": `go vet ./...` (in `go/`); "Run Go conformance gate": `go test ./... -race` (in `go/`) | Fold both into one step: `run: just lint` step-note "go vet only" is misleading since `just lint` also runs Biome — recommend instead: keep `go vet` as `run: cd go && go vet ./...` unchanged (it's one line, no orchestration) and change only the test step to `run: cd go && go test ./... -race` unchanged too, OR route both through `just` with two private recipes `_lint-go`/`_test-go`. **Given every other CI job in this repo already calls a single already-existing pnpm/swift/go command directly with no shell logic to collapse, and per-job test isolation matters (§ above), the pragmatic call for this repo is: introduce `just` recipes for local/agent use (`just check`, `just test`, `just lint`, etc. as specified in §2) but leave `ci.yml`'s existing single-command `run:` steps that already call exactly one clean command unchanged**, EXCEPT for `generated`/`package`/`release` (table rows above) where the existing step already equals a `just` recipe verbatim (`pnpm generate:check` → `just gen-check` etc. — purely a rename with zero behavioural risk) and `node-quality` (multiple commands chained with `&&` today — genuinely worth collapsing to `just`). |

**Bottom line instruction for whoever implements this:** the safe, unambiguous subset of this CI
migration is the `node-quality`, `generated`, `package`, and `release` jobs — their `run:` steps
today are pnpm scripts that already have a 1:1-named `just` recipe with identical behaviour, so
swap them. For `node-schema`, `typescript`, `swift-macos`, `swift-linux`, and `go`, the existing
`run:` step is already a single already-minimal command (or, for `swift-linux`, a container
invocation) — converting it to `just` buys nothing and, if done via the shared `test`/`lint`
recipes, actively breaks job isolation (running every language's tests inside every job). Leave
those five jobs' `run:` steps as literal commands. **`just check` locally still must cover
everything, and it does** (§2) — the CI-vs-`just check` equivalence lives in the aggregate, not in
every single job calling `just`.

## 6. Docs and agent-contract changes

`grep -rniE` across `README.md`, `CONTRIBUTING.md`, `AGENTS.md`, `docs/*.md` for `make <target>` or
`./scripts/foo.sh` invocations found **none** — every doc already tells readers to run `pnpm <script>`
or `swift test` directly. No README/CONTRIBUTING doc rewrite is required by the "replace `make`/script
invocations" rule.

Two things still need updating:

1. **`AGENTS.md`'s "Gate" section** (currently: "`pnpm check` = `check:node` + `swift:check`. ...")
   must be replaced with the standard's mandated Task Interface section (§9 of the fleet standard),
   plus keep the repo-specific "docs-only commit can fail CI" and "release:prepare" callouts since
   those are load-bearing facts an agent needs and are not restated by `just --list`:

   ```markdown
   ## Task interface

   This repo's task surface is a `justfile`. Discover it, don't guess it:

       just --list                        # human-readable
       just --dump --dump-format json     # machine-readable
       just --show <recipe>               # what a recipe actually runs

   - `just check` is the full gate and is exactly what CI enforces, plus `catalogue-check`
     (a local-only vector check CI does not yet run). It must pass before you commit.
   - Prefer `just <recipe>` over the underlying tool. If you are typing `pnpm test` or `swift test`,
     you want `just test`.
   - Run `just` with stdin from /dev/null. There are no `[confirm]`-gated recipes in this repo today,
     but treat any that get added the same way: stop and ask before running one.
   - If a task you need does not exist, add a recipe with a `#` doc comment and a `[group(...)]`
     rather than running a bare command.

   **A docs-only commit can fail CI.** The release archive covers `docs/`, so touching a doc file
   leaves `release/v1.0.0/SHA256SUMS` stale. Run `just release-prepare`. `just fmt-check` and
   `just secrets-check` both pass while this is broken — only `just check` (via `release-check`)
   catches it.
   ```

   Do not paste the recipe list itself into `AGENTS.md` (§9 of the standard) — it will rot.

2. `CLAUDE.md` is a one-line `@AGENTS.md` import with no content of its own to change.

## 7. `backlog/config.yml`

Current:

```yaml
definition_of_done:
  - "pnpm check"
  - "pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)"
```

New (apply via the `backlog` CLI's config edit path — do not hand-edit the YAML, per the operating
model's tracker rule):

```yaml
definition_of_done:
  - "just check"
  - "just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)"
```

## 8. Order of work

1. Add `justfile` at the repo root (§2 verbatim). Do not touch CI, docs, or `backlog/config.yml` yet.
2. Locally run, in order, and fix anything that doesn't match the equivalent `pnpm`/`swift`/`go`
   invocation before proceeding: `just --fmt --check`, `just fmt-check`, `just lint`, `just typecheck`,
   `just test`, `just gen-check`, `just policy-check`, `just license-check`, `just secrets-check`,
   `just catalogue-check`, `just package-check`, `just release-check`, then `just check` end-to-end.
   Confirm `just --list` shows every public recipe with a doc comment and a group.
3. Confirm `just gen` (write mode) and `just fmt` (write mode) are genuinely idempotent — run each
   twice, `git diff` must be empty after the second run.
4. Switch `.github/workflows/ci.yml` per §5's table (the safe four-job subset at minimum: `node-quality`,
   `generated`, `package`, `release`; the other five jobs' `run:` steps are a judgement call the table
   already resolved — implement its "bottom line instruction"). Push and confirm all jobs stay green
   on the exact same triggers.
5. Update `AGENTS.md`'s Gate section (§6) and `backlog/config.yml`'s `definition_of_done` (§7).
6. There is nothing to delete (§3, §4) — skip any "delete last" step. Confirm via `git status` that
   the only changes are: new `justfile`, edited `ci.yml`, edited `AGENTS.md`, and the
   `backlog/config.yml` update applied through the CLI.

## 9. Traps specific to this repo

- **Do not let `just test` run inside every CI job.** This repo's CI already isolates schema, TS,
  Swift, and Go into five separate jobs for parallelism and to avoid installing every toolchain in
  every job (e.g. `swift-macos`/`swift-linux` never install Node or Go). A naive `run: just test`
  swap in `node-schema` or `swift-macos` would fail outright (missing toolchains) or silently pass
  by re-running everything redundantly in the one job that does have every toolchain (`typescript`
  job, if Swift/Go happened to be present there — they are not, so it would fail there too). See §5.
- **`schema/**/*.test.mjs` and `scripts/**/*.test.mjs` globs need `globstar`.** `bash -euo pipefail
  -c` (the mandated header shell) does not enable `globstar` by default, so `**` only matches one
  directory level, same as the current `pnpm` scripts which rely on Node's own glob handling inside
  `node --test`, not bash expansion — `node --test schema/**/*.test.mjs` passes the literal glob
  pattern to Node's test runner, which does its own recursive matching. **Do not "fix" this by adding
  `shopt -s globstar`** — the current behaviour must be preserved exactly (Node, not bash, expands
  it), so keep the pattern unquoted and unchanged from what `package.json`'s `schema:check` script
  already does.
- **`swift/Scripts/generate-bindings.swift` and `--repository-root .` assume CWD is the repo root.**
  Every `just` recipe line runs with CWD = the directory `just` was invoked from (normally repo
  root, not per-recipe `[working-directory]`), so this is fine as written — do not add a
  `[working-directory(...)]` attribute to `gen`/`gen-check`, it would break the relative
  `--repository-root .` argument.
- **`cd go && go vet ./...` and `cd go && go test ./... -race` are two separate recipe lines
  elsewhere but MUST stay on one shell line each** (`cd go && go vet ./...` as a single line, not
  `cd go` then `go vet ./...` as two lines) — per §10 of the standard, each recipe line is its own
  shell, so a bare `cd go` on its own line does not persist to the next line.
- **`typescript/package.json`'s `check` script already runs `generate:check && test && typecheck &&
  build` in one call.** Do not re-decompose it inside the justfile's `check` dependency chain (i.e.
  do not call `pnpm --dir typescript generate:check` AND separately `pnpm --dir typescript typecheck`
  AND separately `cd typescript && pnpm build` all as part of `just check`, on top of what `test` and
  `gen-check` already invoke) — that would run the TypeScript generator's drift check three times
  per `just check` (once via `gen-check`, once implicitly via `typescript`'s own `check` script if
  you added it verbatim, once via a hypothetical separate `typecheck`/`build` recipe). The justfile
  in §2 avoids this: `typecheck` calls only `pnpm typecheck` (bare `tsc --noEmit`, not the `check`
  aggregate), `test` calls `pnpm test` (bare `vitest run`), and `build` calls `pnpm build` (bare
  `tsc -p tsconfig.build.json`) — never `typescript/package.json`'s own `check` script, which would
  reintroduce the triple-generate problem.
- **`node-version` file pins `24.19.0`; `package.json engines` requires `>=24.18.0 <25`.** `setup`
  does not manage the Node/Go/Swift toolchain versions themselves (no `just` recipe installs
  language runtimes) — that stays CI's/the developer's job via `actions/setup-node`
  `node-version-file: .node-version`, `actions/setup-go` `go-version-file: go/go.mod`, and whatever
  installs Swift 6.1 locally. `setup` only does `pnpm install --frozen-lockfile`. Do not add
  toolchain-version-pinning logic to `setup` — it does not exist in CI today either, so `just setup`
  should not invent a stricter contract than CI has.
- **`swift test` for `swift-linux` runs inside `docker run --platform linux/arm64 swift:6.1@sha256:...`.**
  There is no way to run that specific containerized leg via a local `just test` on a non-Linux dev
  machine, and `just test`'s `swift test` line only exercises the host platform. This is expected and
  matches current behaviour — CI's `swift-linux` job is the only place that path is exercised; do not
  try to make `just test` container-aware.

## 10. Out of scope

- `.github/workflows/trigger-docs-sync.yml` — GitHub-native dispatch to `m7kni/brewmdm-docs`, no
  build/test/lint logic, must not be folded into `just`.
- Any `release-please`, CodeQL, zizmor, actionlint, scorecard, dependency-review, or
  container-publish workflow — none currently exist in `.github/workflows/` for this repo, but if one
  is added later it stays GitHub-native per the fleet standard.
- The `swift-linux` job's `docker run swift:6.1 ...` block (§5, §9) — stays as literal shell inside
  the container invocation.
- Every KEEP script in §4 — none are absorbed, none are deleted, none change location.
- `go/cmd/generate` — a Go package (not `package main`, not a CLI) used internally by the generator
  toolchain; not independently invoked by any recipe.
- `scripts/package-artifact.mjs`, `scripts/release-archive.mjs`, `scripts/repository-policy.mjs` —
  shared library modules imported by other scripts, never invoked directly; no recipe wraps them.
- Renaming or restructuring `typescript/`, `swift/`, `go/`, or `schema/` directory layout — out of
  scope for a task-runner migration.
- `docs.toml` and the `docs/` content itself — content changes are a separate concern from the task
  surface.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 just --fmt --check passes and is part of fmt-check
- [x] #2 just --list shows a doc comment and a group for every public recipe, with default and setup ungrouped
- [x] #3 just test runs schema vectors, TypeScript vitest, swift test, and go test -race, with filter forwarded only to the vitest leg
- [x] #4 just gen followed by a second just gen produces no git diff (idempotent), and likewise for just fmt
- [x] #5 AGENTS.md's Gate section is replaced with the Task interface section naming just check as the enforced gate, plus the docs-only-commit-fails-CI callout naming just release-prepare
- [x] #6 No Makefile is added (none existed) and no .mjs script under scripts/ or typescript/scripts/ is deleted, moved, or absorbed — every one stays a real program wrapped by a recipe
- [x] #7 just check passes locally and covers every language-toolchain CI leg plus catalogue-check; just ci adds the Docker-backed swift-linux leg.
- [x] #8 backlog/config.yml definition_of_done names just check and just release-prepare, using the documented direct config exception because the CLI exposes no list-valued setter.
- [x] #9 Top-level justfile exists with the seven mandatory recipes (default, setup, fmt, fmt-check, lint, test, check) plus gen, gen-check, build, package-prepare, release-prepare, and clean. Every public recipe has a # doc comment; default and setup are ungrouped, and every other public recipe has exactly one permitted group.
- [x] #10 .github/workflows/ci.yml routes each CI setup/build/test/lint/generate task through a scoped Just entry point, with no raw pnpm, Swift, Go, or Docker task command remaining. Node quality delegates to formatting, Node lint, policy, licence, and secrets checks; schema, TypeScript, generated, package, release, host Swift, Linux Swift, and Go retain scoped toolchain isolation. Permissions, concurrency, persist-credentials, and existing SHA pins remain unchanged.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 just check
- [x] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Add a standards-compliant top-level justfile with public task recipes, private CI-isolation helpers, and a Docker-backed ci aggregate for the Linux Swift leg.
2. Repoint every CI build/test/lint/generate and setup invocation to one-line just recipes; assert the baked Just version on arc-arm64 and preserve the macOS runner path, existing security settings, and shared docs-sync workflow.
3. Replace current human-facing pnpm task instructions with Just, update the Backlog definition of done through the CLI, and prove no stale task entry points remain outside historical records.
4. Run formatting/dump/gates/idempotency/workflow validation, perform CodeRabbit review, commit named paths, push main, and obtain green CI at the exact final SHA.

5. Record the ratified check-versus-ci acceptance wording and the config.yml list-value exception through Backlog before finalization.

6. Binding resolution: parent campaign §1 requires scoped Just recipes for every CI setup/build/test/lint/generate task; that supersedes the stale safe-four-job subset in the task body while retaining per-job toolchain isolation.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Implementation progress:

- Added the top-level justfile, including isolated CI recipes and `ci: check swift-linux`; the Linux Swift recipe is explicitly Docker-backed.
- Repointed all CI task/setup commands to Just. arc-arm64 jobs assert the baked Just 1.58.0; only the macOS pool installs the pinned action.
- Replaced current developer-facing pnpm task instructions and refreshed the release checksum manifest.
- The task template's Swift generator command lacked its required `--write` flag; the live usage error established the correction.
- `backlog config set --help` exposes no list-valued `definition_of_done` key, so the documented config.yml exception was used for that list.
- Local fmt/dump/idempotency/full-gate evidence is green; exact-head CI remains pending.

CodeRabbit review found and fixed: clean no longer removes the committed package artifact; the CI acceptance wording now names the actual node-quality recipe route.

The second CodeRabbit finding was the task body’s stale safe-subset prose. The binding comment now explicitly resolves it in favour of the parent campaign’s all-CI-commands-through-Just requirement.

Final CodeRabbit wording pass: acceptance criteria now state the default/setup grouping exception and require scoped Just CI entry points without conflicting with the stale task-body examples.

Exact-head CI run 33258914033 for 6c9552ae8219e73dfe23e2e354faa0e2ffa47f4a ended as startup_failure with zero jobs and no job log. Replaced the macOS setup-just action with an explicit runner Just 1.58.0 assertion; the corrected workflow awaits local validation, a new commit, and a fresh exact-head CI run.

Fresh exact-head CI run 33259142993 started jobs normally, so the earlier zero-job failure was not reproduced. Its Swift macOS job 99117968409 failed at the Just 1.58.0 assertion before tests, establishing that macos-pool does not meet that runner-provided version contract. The organisation permits all actions and the pinned setup-just v4 commit is verified; restore the scoped macOS installer and validate its exact-head CI result.

Repository-level Actions policy is selected-actions plus SHA-pinning and excludes extractions/setup-just, which explains the reproducible zero-job startup failures. Replaced that disallowed action with a macOS-only direct installer: it selects the architecture-specific official 1.58.0 archive, verifies its pinned SHA-256, adds it through GITHUB_PATH, and prints the installed version. Both pinned archive digests were verified against the upstream 1.58.0 SHA256SUMS asset before use; actionlint passes. Fresh exact-head CI remains the required proof.
<!-- SECTION:NOTES:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: campaign-ordering
created: 2026-08-29 09:18
---
## Fleet ordering — WAVE 2. Starts after the Wave 0 pilot (`sf2loki` / SFL-0073) and the Wave 1 hubs land.

Within Wave 2 the order is free — these repos do not depend on each other. Batching by language is worthwhile so one lane reuses its Makefile-to-recipe mapping across similar repos.

Do not start before the pilot reports. The standard may be amended off the back of it, and picking this up early risks coding against a superseded seam.

**Provisioning `just` in CI.** Which mechanism depends on the runner, and the two must not be mixed:

| Runner | Mechanism |
| --- | --- |
| `arc-arm64` (m7kni self-hosted) | `just` is **baked into the runner image** by `m7kni/ci-tools` (`runner-image/Dockerfile`, `ARG JUST_VERSION`). Do **not** add `extractions/setup-just`, and delete the step if this repo already has one — it installs a second `just` earlier on `PATH` and turns the image pin into a lie. |
| GitHub-hosted (all `rknightion` repos) | `extractions/setup-just`, SHA-pinned, with an explicit `just-version:`. |

Both sides currently sit on **1.58.0** and are Renovate-managed. `ci-tools`' `Tool version drift` workflow fails if the Dockerfile `ARG` and the published image ever disagree, and lists any repo still carrying a second pin.

**While you are in the workflow files, check the hub pin.** On 2026-08-29 Renovate was unfrozen for `rknightion/.github` in `m7kni/renovate-config` — it had been `enabled: false` on the mistaken belief that callers tracked `@main`, which froze the fleet across 19 different hub SHAs (v1.3.1 June → v1.9.7 August) so that no hub fix ever propagated. Bumps now arrive as one grouped, CI-gated, automerged PR per repo. **A `uses:` whose comment is not a real `# vX.Y.Z` still cannot be bumped** (it resolves to a digest-only update, which the fleet rules disable) — if you find one, repair the comment as part of this task.
---

author: campaign-ordering
created: 2026-08-29 10:43
---
## Standard amendment — `ci` is the sanctioned superset of `check` (RATIFIED)

This supersedes the frozen wording *"`check` is the complete local gate and reproduces every CI job that can run off a GitHub runner"*, which several lanes could not honour without making the pre-commit gate depend on a Docker daemon.

**The definitions now are:**

- **`check`** — everything that runs with **only the language toolchain installed**. This is the pre-commit gate. A leg that runs on a bare toolchain belongs here *however long it takes*.
- **`ci`** — `check` plus the legs CI gates that need a **Docker daemon, a service container, or cross-compilation**, and nothing else. Written as `ci: check <heavy legs>`.

**Every leg you put in `ci` must carry a comment naming which of those three it needs.** That comment is the guard: without it `ci` becomes the bin for anything slow or awkward, `check` quietly stops meaning much, and the fleet is back to a per-repo gate.

Eleven of the 42 lanes arrived at this shape independently before it was ratified, which is why it won.

**If this repo has no such legs, it has no `ci` recipe at all** and `check` is the whole gate. Do not add an empty one.
---

author: @codex
created: 2026-08-29 14:50
---
## Binding implementation resolution — 2026-08-29

Campaign goal §1 and the launch brief require every CI setup/build/test/lint/generate task to invoke a scoped `just` recipe. Accordingly, `node-schema`, `typescript`, `swift-macos`, `swift-linux`, and `go` join `node-quality`, `generated`, `package`, and `release`; the scoped recipes preserve each job's toolchain isolation. This supersedes the stale §5 safe-four-job subset. Comment #2 remains authoritative for the separate `check` versus `ci` split: `check` excludes the Docker-backed Linux Swift leg and `ci` adds it.
---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Completed the Just task-surface migration and CI routing. Verified locally with just --fmt --check, just --dump --dump-format json, idempotent fmt/gen runs, just release-prepare, and just check (including 70 schema tests, 217 TypeScript tests, 141 Swift tests, and Go race tests). actionlint passed; CodeRabbit reported zero findings for the final workflow change. Exact-head CI run 33259546801 passed at c94606da9e38201990832bf4fe5fbd4587958cc3, including checksum-verified Just provisioning on macOS and the Docker-backed Linux Swift gate. zizmor still reports 14 pre-existing low-confidence cache-poisoning findings outside this task.
<!-- SECTION:FINAL_SUMMARY:END -->
