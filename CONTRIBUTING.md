# Contributing to BrewMDM Protocol

## Development gate

Use Node 24.18.0, pnpm 11.18.0, and Swift 6.1 or newer:

```bash
corepack enable
pnpm install --frozen-lockfile
pnpm check
```

Behavior changes use strict test-driven development: observe a focused failure,
make the smallest implementation pass, then refactor while green. Golden
canonical bytes and digests are fixed review data; do not derive expected
values with an implementation under test.

## Changing the protocol

JSON Schema 2020-12 under `schema/` is authoritative. A change must update the
normative documentation, valid and invalid vectors, deterministic TypeScript
and Swift output, and both conformance suites. Never silently reassign a schema
ID or change canonical bytes under an existing ID.

Generated files are reviewed but not edited by hand. Run the generators and
commit their deterministic output. `pnpm generate:check` fails on drift.

## Developer Certificate of Origin

All commits require a `Signed-off-by` trailer certifying the Developer
Certificate of Origin 1.1. Use `git commit -s`.

Contributions are licensed under Apache-2.0. No contributor licence agreement
is required.
