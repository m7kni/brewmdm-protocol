# BrewMDM protocol

JSON Schema plus generated Go, Swift and TypeScript, and hand-written strict decoders. **Immutable per
revision** — both consumers pin it by SHA.

Parent guidance is in `../CLAUDE.md` — the lockstep repin and its `rg --hidden` trap.

## Gate

`pnpm check` = `check:node` + `swift:check`. `check:node` alone covers format, lint, policy tests,
schema, TypeScript, generated-code drift, licence, secrets, package and release checks.

**A docs-only commit can fail CI.** The release archive covers `docs/`, so touching a doc file leaves
`release/v1.0.0/SHA256SUMS` stale. Run `pnpm release:prepare`. `format:check` and `secrets:check` both
pass while this is broken — only the full `check:node` catches it.

## Cutting a change

Order matters, and step 1 is not optional:

1. Write the batch document in `docs/` first — what changes, why, the exact records, the bounds and
   where they live, the hash-revision consequences, and what is deliberately *not* in the batch.
   Freeze it before touching a schema file.
2. Schema and `*-limits.v1.json` files.
3. Regenerate all three language bindings.
4. Hand-written strict decoders.
5. Conformance tests and vectors.
6. `pnpm release:prepare`.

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
