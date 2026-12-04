# Loop: brewmdm-protocol
guarded-paths: .github/workflows/**, justfile, LOOP.md
tier: guarded
gate: just check
ci-required: ci-success, pr-metadata-success
ci-budget: 9m
release-on-push: no
deploy-on-push: no
grafana-stack: none
tracker: github
landing: pr

Gate notes: `just check` (every check that needs only the language toolchains, plus `catalogue-check`) is the
gate, and hosted CI runs it as `ci-success`. `just ci` adds the Docker-backed Linux Swift leg. Before
pushing, changed-file formatting and light lint only (`just --fmt --check`, `git diff --check`,
`biome format`/`biome lint` on changed JS/TS files, `gofmt` on changed Go files, `actionlint` on
changed workflows) may run locally; no tests, no compiles, no `tsc` typecheck, no full-repo lint, no
Docker or Swift legs, and no local-load or concurrency caps (all stay in hosted CI), except committed generated files (the bindings), which may be produced locally in bounded batches even though generation may compile. Run `just` with
stdin from `/dev/null`; treat any `[confirm]` recipe as destructive. Tier is guarded because the repo is
an immutable-per-revision wire contract: control-plane and macos-agent pin it by SHA, so a landed change
that is later reverted orphans their pins.

CI waits: auto-merge waits for required checks, so arm and move on. Wait (the run's one `run-drive wait`) only when the next step needs the result: a red proof, an open stacked base, a repair log, a deploy or stage proof of a merged change, or the closing `ci-required:` check.

Red proof runs in hosted CI, started by the root: push the red commit as a scratch draft PR on `<lane branch>-red-never-merge` titled `[never merge]`, open the real PR ready at the same time with `--no-auto`, arm it once the red run fails for the right reason, then close the scratch PR and delete its branch. Local test runs are not a red proof.

Main between landings: before each landing read main's latest required-check state once, never waiting; red main takes only its fix or a listed flake with an open fix issue; at stop check `ci-required:` once on final main.

Re-sync per run.md.

Maintainers: the tracker working model is `~/repos/agent-docs/docs/github-tracker.md`.

## Queue

- The queue is open GitHub issues labelled `ready`. The retired board is historical only.
- Only the root writes issues and labels, using `gh`. A lane reports its proposed
  label changes and acceptance evidence.
- A queue row names `#N`; a legacy id (`BMP-0031`) resolves with `just issue <ID>`.
- Never queue the Dependency Dashboard (#28) or a `blocked`, `needs-owner` or `needs-triage` issue.

## Credentials

None held. CI authenticates only the docs-sync trigger, through the OpenBao role
`brewmdm-docs-sync-protocol`.

## Traps

- **A change here is a change to two other codebases.** A cut is not done until both consumers are
  repinned: control-plane carries the pin in `go.mod`, `go.sum` and `.github/workflows/ci.yml`,
  macos-agent the full SHA in many files; neither count is written here, so count them.
  Count a pin with `rg --hidden -io -F <sha> . | wc -l`: never
  `-c`, which counts lines. Acceptance is that the old SHA returns nothing in either consumer and the
  new count equals the old; historical citations inside task files are not pins and are never
  rewritten. The rest of the counting traps live in macos-agent's `AGENTS.md`.
- **Cite a revision by the commit that carries the contract,** never the head at report time: run
  `git show --stat <rev>` and see the file in the list before writing "revision X contains Y". Prove
  a repin from the consumer's own pin (`go.mod`, `Package.swift`, `Package.resolved`), not from the
  protocol log. Never write a historical revision in full into prose in a consumer repo.
- **Name a disposition for every consumer** when an enum case, a field's meaning, a unit or a
  nullability changes: in scope, or re-validated and unaffected with the check that proves it. A repin
  proves both repos compile, not that either reads the changed field.
- **A docs-only commit can fail CI.** The release archive covers `docs/`, so touching a doc leaves the
  `release/` `SHA256SUMS` stale. Run `just release-prepare`; `just fmt-check` and `just secrets-check`
  pass while it is broken and only `just check` (via `release-check`) catches it.
- **Cut a change in order:** write and freeze the batch document in `docs/`, then schema and
  `*-limits.v1.json`, regenerate all three language bindings, hand-written strict decoders,
  conformance tests and vectors, then `just release-prepare`.
- **Every numeric bound lives in a `*-limits.v1.json` file and nowhere else.** A schema that validates
  proves nothing about a bound being enforced: assert the limits value is what all three languages
  apply. Window and view dimensions are presentation, never protocol bounds.
- **An out-of-vocabulary `subcommand` cannot be decoded at all,** so it cannot test agent-side refusal;
  a valid `mutating: true` offer can.
- **`agent-diagnostics-configuration.v1` is unsigned on purpose.** The endpoint reverts to the default
  on expiry, on fetch failure and on decode failure; retaining a level through a failure breaks the
  argument that lets it be unsigned.
- **Issue numbers `#1` to `#16` are the retired pre-board archive** (deleted from GitHub before the board move; their text is in git history before the Phase 1 scrub commit), not live
  issues; new issue numbers start at `#60`. Never queue or cite one as a live issue.

## Mutexes

None recorded.
