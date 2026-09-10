# BrewMDM protocol

JSON Schema plus generated Go, Swift and TypeScript, and hand-written strict decoders. **Immutable per
revision** — both consumers pin it by SHA.

The campaign model, standing constraints and wave procedures are the two board documents:
`backlog doc list --plain`.

**A change here is a change to two other codebases.** Neither consumer is repinned by anything in
this repo, so a cut is not done until both are: control-plane carries a 12-character pseudo-version
in `go.mod`, macos-agent the full 40-character SHA in 14 files. The counting traps that half-land
that repin live in `macos-agent/CLAUDE.md`, where the pins are.

## Task interface

This repo's task surface is a `justfile`. Discover it, don't guess it:

    just --list                        # human-readable
    just --dump --dump-format json     # machine-readable
    just --show <recipe>               # what a recipe actually runs

- `just check` is the pre-commit gate: every check that runs with only the language toolchains,
  plus the local-only `catalogue-check` vector validation. `just ci` additionally runs the
  Docker-backed Linux Swift leg.
- Prefer `just <recipe>` over the underlying tool. If you are typing `pnpm test` or `swift test`,
  you want `just test`.
- Run `just` with stdin from `/dev/null`. There are no `[confirm]`-gated recipes in this repo today,
  but treat any that get added the same way: stop and ask before running one.
- If a task you need does not exist, add a recipe with a `#` doc comment and a `[group(...)]` rather
  than running a bare command.

**A docs-only commit can fail CI.** The release archive covers `docs/`, so touching a doc file leaves
`release/v1.0.0/SHA256SUMS` stale. Run `just release-prepare`. `just fmt-check` and
`just secrets-check` both pass while this is broken — only `just check` (via `release-check`) catches
it.

## Cutting a change

Order matters, and step 1 is not optional:

1. Write the batch document in `docs/` first — what changes, why, the exact records, the bounds and
   where they live, the hash-revision consequences, and what is deliberately *not* in the batch.
   Freeze it before touching a schema file.
2. Schema and `*-limits.v1.json` files.
3. Regenerate all three language bindings.
4. Hand-written strict decoders.
5. Conformance tests and vectors.
6. `just release-prepare`.

Every numeric bound lives in a `*-limits.v1.json` file and nowhere else. Window and view dimensions
are presentation, not protocol bounds, and never belong there.

A schema that validates proves nothing about the bound being enforced — assert that the limits file's
value is the value all three languages actually apply.

## Shared-contract discipline

Changing an enum case, a field's meaning, a unit or a nullability changes a contract two repos consume.
Enumerate the consumers and give each an explicit disposition: in scope this wave, or re-validated and
unaffected with the check that proves it. "Nobody edits that file" is not a disposition — a repin proves
both repos compile, not that either one reads the changed field.

## Existing shape worth knowing

- `operation.v1.schema.json` carries 9 records; only `operationRequest` and `operationOffer` hold
  `operation`/`target`. The downstream 7 key off `operationId`, `deliveryAttemptId` and `offerDigest`.
- `$defs.commandRequest` / `$defs.commandOffer` mirror those with a closed 16-term `subcommand` enum,
  ten read-only and six mutating, bound by an `allOf` — and the strict decoder enforces
  `commands[subcommand] == mutating`. An out-of-vocabulary subcommand therefore cannot be decoded at
  all, so it cannot be used to test agent-side refusal; a valid `mutating: true` offer can.
- `agent-diagnostics-configuration.v1` is unsigned on purpose because it grants no authority. The
  endpoint reverts to the default on expiry, **on fetch failure and on decode failure** — that property
  is why it can be unsigned, so retaining a level through a failure breaks the argument, not just the
  contract.

<!-- BACKLOG.MD GUIDELINES START -->
<!-- backlog.md-instructions-version: 1.50.1 -->
<CRITICAL_INSTRUCTION>

## Code graph

`graft/` is a local, gitignored index of this repo: every symbol, its `file:line` span, and the call
edges between them. Built by tree-sitter - no LLM, no key, no network. Six MCP tools serve it, and
each refreshes the graph before answering, so results include uncommitted edits. `just graft-build`
creates it on a fresh clone.

- `graft_repo_map` - directory clusters, per-directory hub symbols, global hotspots. One call for
  "explain this codebase" or landing in an unfamiliar area. Do not then walk every subsystem it names.
- `graft_file_api` - every signature in one file with spans, about a tenth of the cost of reading it.
  Use before editing or wiring into a file.
- `graft_find_all` - regex over every indexed file, hits grouped by enclosing symbol and ranked by
  coupling. **This is the reliable primitive.** Use it whenever you need every occurrence.
- `graft_find_code` - ranked natural-language retrieval, lexical only. It ranks on name overlap with
  your question, so it lands when the code is named the way you asked and drifts when it is not.
  Weak hits mean switch tool, not re-ask.
- `graft_trace_calls` - precomputed call edges. Correct for module-level functions. **It misses calls
  made through a receiver** (`obj.method(...)`, `Class.method(...)`). A "no indexed callers" result is
  not evidence a symbol is unused - confirm with `graft_find_all` before you rename it, change its
  signature or delete it.
- `graft_check_freshness` - drift report, never auto-refreshes.

Use `Grep` and `Read` freely for anything graft does not index. It covers source files only, so
markdown, YAML, Helm charts, the `justfile` and JSON fixtures are invisible to it.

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
