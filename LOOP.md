# Loop: brewmdm-protocol
guarded-paths: .github/workflows/**, justfile, LOOP.md
tier: guarded
gate: just check
ci-required: ci-success
release-on-push: no
deploy-on-push: no
grafana-stack: none
tracker: github
landing: pr

Gate notes: `just check` is the pre-commit gate (every check that needs only the language toolchains, plus
`catalogue-check`, which CI also runs). `just ci` adds the Docker-backed Linux Swift leg. Run `just` with
stdin from `/dev/null`; treat any `[confirm]` recipe as destructive. Tier is guarded because the repo is
an immutable-per-revision wire contract: control-plane and macos-agent pin it by SHA, so a landed change
that is later reverted orphans their pins.

Maintainers: the tracker working model is `~/repos/agent-docs/docs/github-tracker.md`.

## Queue

- The queue is `just tracker queue`: open issues of `m7kni/brewmdm-protocol` at Status `Ready` on the
  m7kni Project (number 2). The retired Backlog.md board's documents are frozen history in `.github/tracker/history/`, never the queue.
- A charter selects work by labels and Project fields (Status, `Lane`, type, `Priority`), never by a
  list of legacy ids.
- Only the root writes issues and the Project, through `just tracker`. A lane returns the status
  change and the AC ticks it wants.
- A queue row names the issue as `#N`. A legacy id (`BMP-0031`) resolves with `just issue <ID>`.
- Never queue the Renovate Dependency Dashboard (#28), and never queue a `needs-triage` issue.

## Credentials

None held. CI authenticates only the docs-sync trigger, through the OpenBao role
`brewmdm-docs-sync-protocol`.

## Traps

- **A change here is a change to two other codebases.** A cut is not done until both consumers are
  repinned: control-plane carries the pin in `go.mod`, `go.sum` and `.github/workflows/ci.yml`,
  macos-agent the full SHA in many files; neither count is written here, so count them.
  Count a pin with `rg --hidden -io -F <sha> . -g '!docs/history/**' | wc -l`: never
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
- **Issue numbers `#1` to `#16` are the retired pre-board archive** in `docs/history/issues/`, not live
  issues; new issue numbers start at `#60`. Never queue or cite one as a live issue.

## Mutexes

None recorded.
