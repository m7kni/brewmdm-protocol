# Loop: brewmdm-protocol
tier: guarded
gate: just check
ci-required: "Formatting, lint, and repository policy", Generated bindings, Go conformance, Package artifact, Release archive, Schema and vectors, Swift conformance, TypeScript conformance
release-on-push: no
deploy-on-push: no
receiver: https://loopwatch.m7kni.com
grafana-stack: none

Gate notes: `just check` is the pre-commit gate (every check that needs only the language toolchains, plus
the local-only `catalogue-check`). `just ci` adds the Docker-backed Linux Swift leg. Run `just` with
stdin from `/dev/null`; treat any `[confirm]` recipe as destructive. Tier is guarded because the repo is
an immutable-per-revision wire contract: control-plane and macos-agent pin it by SHA, so a landed change
that is later reverted orphans their pins.

## Credentials

None held. CI authenticates only the docs-sync trigger, through the OpenBao role
`brewmdm-docs-sync-protocol`.

## Traps

- **A change here is a change to two other codebases.** A cut is not done until both consumers are
  repinned: control-plane carries a 12-character pseudo-version in `go.mod`, macos-agent the full SHA in
  many files. The counting traps that half-land a repin live in macos-agent's `AGENTS.md`.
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

## Mutexes

None recorded.
