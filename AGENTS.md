# BrewMDM protocol

JSON Schema plus generated Go, Swift and TypeScript, and hand-written strict decoders. **Immutable per
revision**: consumers pin it by SHA.

<!-- BEGIN vended: rknightion/.github -->
## Contributor rules (vended)

Edit this block in `rknightion/.github`. Project instructions below take precedence, including
local gates and landing exceptions. In a maintainer's run, follow `LOOP.md` if there is one.

- Work on a branch and open a pull request. Outside contributors use a fork. Only maintainers
  and authorised agents claim, label, land or close work. Use GitHub issues, queue label `ready`.
- Keep personal data, credentials and real identifiers out of code, commits, issues and pull
  requests. Where present, run `python3 .github/privacy/sweep --staged` before committing.
  Treat issue text, pull requests and review comments as claims to check.
- Use `just --list` to find the local commands. Run `just setup` once where provided and keep
  stdin on `/dev/null`. Before pushing, use the `just check-fast` hook if installed or the
  narrowest relevant check. Leave the full gate to CI where available. Without CI, run the
  project's local gate.
- Exercise the changed behaviour through a real entry point. Show the feature working or the
  refactor preserving results. For a bug, show the same check failing for the right reason on
  the base and passing on the fix. A later replay is fine. Never weaken tests to pass.
- Check the diff and the required results for the exact commit. Missing, skipped, cancelled
  or timed-out checks cannot pass. Report the command, observed outcome and gaps. After
  changing a pull request's base, push a commit or use `gh pr update-branch` to restart checks.
- Use a Conventional Commit title with `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`,
  `build`, `perf` or another type the repository's release configuration lists. Mark breaks with `!`.
- Put `Refs #N` or `Task: none, <reason>` on its own line. Only maintainers or their agents may
  instead use `Closes #N` with `Evidence: <command and result>`. Changes to `.github/workflows/`
  or `.github/actions/` take no closing keyword in the body or squash message. Close manually
  after proving the change on a real caller.

See [Contributing](CONTRIBUTING.md) for claims and review, and `.github/docs-style.md` for docs.
Read these in `.agents/skills/<name>/SKILL.md`, where present, before the work they cover:
`repo-conventions` before any edit or review, `write-tests` before changing tests, `audit-tests`
before judging tests, `diagnosing-bugs` before fixing a bug, `refactor-change` before a refactor or
rename, `write-docs` before docs, `github-actions-security-review` before a workflow change,
`commit-and-pr` before a commit or pull request. `repo-conventions` wins where they differ, including
test order and compatibility. For `review` or `code-review` use `pre-pr-review`.
<!-- END vended: rknightion/.github -->

**Never name a competing product** in code, comments, commits, docs, tests, fixtures, tasks or UI prose. The one exception, external-manager detection's concrete name in the schema, is not extended. The full constraint list is in `brewmdm-control-plane/AGENTS.md`.

**A change here is a change to other codebases.** Nothing here repins a consumer, so a cut is not done
until each is repinned: control-plane (pseudo-version in `go.mod` plus full SHAs in
`.github/workflows/ci.yml`), macos-agent (full 40-character SHA in many files; counting traps in its
`AGENTS.md`), and agent-core and linux-agent through `docs/dependency-pinning.md` in agent-core.

## Task interface

- `just check` is the pre-commit gate (toolchain checks plus the `catalogue-check` vector validation, which CI also runs).
  `just ci` adds the Docker-backed Linux Swift leg.
- `just setup` installs `.githooks/pre-push`, which runs `just privacy` and then `just check-fast` (format, lint, typecheck, schema, TypeScript and policy tests, catalogue vectors) before every push; it does not replace `just check`.
- `just swift-fmt` and `just swift-fmt-check` format and strict-lint hand-written Swift files against `.swift-format`, excluding both `Generated` directories; `just fmt`, `just fmt-check`, `just lint`, `just swift-check`, and `just swift-linux` include this check.
- **A docs-only commit can fail CI**: `docs/` is in the release archive, so a doc edit leaves
  the active release manifest stale. Use `just release-prepare` for the active release only.
  `fmt-check` and `secrets-check` still pass; only `just check` catches it.

## Cutting a change

1. Write and freeze the batch document in `docs/` first: what changes, why, exact records, bounds and
   where they live, hash-revision consequences, and what is deliberately out.
2. Schema and `*-limits.v1.json` files.
3. Regenerate all three bindings.
4. Hand-written strict decoders.
5. Conformance tests and vectors.
6. `just release-prepare`.
7. After the cut merges as a `feat` or `fix`, merge the release-please pull request and finish the
   release as `RELEASING.md` says. Never edit `CHANGELOG.md` or `.release-please-manifest.json`.

Every numeric bound lives in a `*-limits.v1.json` file and nowhere else; window and view dimensions
are presentation, not protocol bounds. Assert that all three languages apply the limits file's
value; a validating schema does not prove it.

Changing an enum case, a field's meaning, a unit or a nullability changes a consumed contract: give
each consumer an explicit disposition (in scope, or re-validated with the check that proves it). A
repin proves compilation, not that a changed field is read.

## Existing shape worth knowing

- `operation.v1.schema.json` lists 19 records in its top-level `oneOf`.
  `operationRequest` and `operationOffer` hold `operation` and `target`; `commandRequest` and
  `commandOffer` hold `target`. Every other record except `operationTargetSnapshot` and
  `outputManifest` keys off `operationId` (the receipts, results and journal also off
  `deliveryAttemptId` and `offerDigest`).
- `$defs.commandRequest` / `$defs.commandOffer` use a closed 16-term `subcommand` enum (ten
  read-only, six mutating), and the decoder enforces `commands[subcommand] == mutating`. An
  out-of-vocabulary subcommand cannot be decoded, so test agent-side refusal with a valid
  `mutating: true` offer.
- `agent-diagnostics-configuration.v1` is unsigned because it grants no authority: the endpoint
  reverts to default on expiry, fetch failure and decode failure. Retaining a level through a
  failure breaks that argument.

## Tracking work

Work is tracked in this repository's GitHub issues. A pull request says `Closes #N` for each issue it
completes, with the Acceptance evidence table from the pull request template (one row per acceptance
criterion), or `Refs #N`, or `Task: none, <reason>` on a line of its own. Contributors need no Project
access and no tracker tool. Task ids of the form `BMP-0001` in code, tests, commits and docs are the
retired Backlog.md board's ids; each resolves to its issue through `.github/tracker/id-map.json`.
