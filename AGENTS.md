# BrewMDM protocol

JSON Schema plus generated Go, Swift and TypeScript, and hand-written strict decoders. **Immutable per
revision**: consumers pin it by SHA.

Loops: the protocol lives in `~/repos/agent-docs/sources/loop/` (this board's "Loop protocol pointer" doc points there); this repository's loop facts are in `LOOP.md`.

**Never name a competing product** in code, comments, commits, docs, tests, fixtures, tasks or UI prose. The one exception, external-manager detection's concrete name in the schema, is not extended. The full constraint list is in `brewmdm-control-plane/AGENTS.md`.

**A change here is a change to other codebases.** Nothing here repins a consumer, so a cut is not done
until each is repinned: control-plane (pseudo-version in `go.mod` plus full SHAs in
`.github/workflows/ci.yml`), macos-agent (full 40-character SHA in many files; counting traps in its
`AGENTS.md`), and agent-core and linux-agent through `docs/dependency-pinning.md` in agent-core.

## Task interface

- `just check` is the pre-commit gate (toolchain checks plus the local-only `catalogue-check` vector validation).
  `just ci` adds the Docker-backed Linux Swift leg.
- **A docs-only commit can fail CI**: `docs/` is in the release archive, so a doc edit leaves
  `release/v1.0.0/SHA256SUMS` stale. Run `just release-prepare`. `fmt-check` and `secrets-check` still pass; only `just check` catches it.

## Cutting a change

1. Write and freeze the batch document in `docs/` first: what changes, why, exact records, bounds and
   where they live, hash-revision consequences, and what is deliberately out.
2. Schema and `*-limits.v1.json` files.
3. Regenerate all three bindings.
4. Hand-written strict decoders.
5. Conformance tests and vectors.
6. `just release-prepare`.

Every numeric bound lives in a `*-limits.v1.json` file and nowhere else; window and view dimensions
are presentation, not protocol bounds. Assert that all three languages apply the limits file's
value; a validating schema does not prove it.

Changing an enum case, a field's meaning, a unit or a nullability changes a consumed contract: give
each consumer an explicit disposition (in scope, or re-validated with the check that proves it). A
repin proves compilation, not that a changed field is read.

## Existing shape worth knowing

- `operation.v1.schema.json` carries 9 records; only `operationRequest` and `operationOffer` hold
  `operation`/`target`. The other 7 key off `operationId`, `deliveryAttemptId` and `offerDigest`.
- `$defs.commandRequest` / `$defs.commandOffer` use a closed 16-term `subcommand` enum (ten
  read-only, six mutating), and the decoder enforces `commands[subcommand] == mutating`. An
  out-of-vocabulary subcommand cannot be decoded, so test agent-side refusal with a valid
  `mutating: true` offer.
- `agent-diagnostics-configuration.v1` is unsigned because it grants no authority: the endpoint
  reverts to default on expiry, fetch failure and decode failure. Retaining a level through a
  failure breaks that argument.

<!-- BACKLOG.MD GUIDELINES START -->
<!-- backlog.md-instructions-version: 1.50.1 -->
<CRITICAL_INSTRUCTION>

## Backlog.md Workflow

This project uses Backlog.md for task and project management.

**For every user request in this project, run `backlog instructions overview` before answering or taking action.**

Use the overview to decide whether to search, read, create, or update Backlog tasks.

Before task lifecycle actions, read the matching detailed guide:
- `backlog instructions task-creation` before creating or splitting tasks
- `backlog instructions task-execution` before planning, changing status or assignee, adding a plan or implementation notes, or implementing task work
- `backlog instructions task-finalization` before checking acceptance criteria, writing final summaries, or moving tasks to terminal statuses

Use `backlog <command> --help` before running unfamiliar commands. Help shows options, fields, and examples.

Do not edit Backlog task, draft, document, decision, or milestone markdown files directly. Use the `backlog` CLI so metadata, relationships, and history stay consistent.

</CRITICAL_INSTRUCTION>
<!-- BACKLOG.MD GUIDELINES END -->
