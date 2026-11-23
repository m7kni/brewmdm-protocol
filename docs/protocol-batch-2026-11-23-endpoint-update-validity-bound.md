# Protocol batch: endpoint update validity bound

## Rule

`manifestValiditySeconds` in `schema/endpoint-update-limits.v1.json` is an inclusive maximum on
`expiresAt - issuedAt` for both the endpoint update manifest and the rollback directive. A window of
exactly `manifestValiditySeconds` is accepted; one second more is refused. The existing
`expiresAt > issuedAt` and safe-integer rules are unchanged. The rule applies in the Go, Swift and
TypeScript strict decoders and in the signed-bytes builders that share their validators, and each
language reads the value from its generated limits export.

The decoders hold no clock. Freshness against the current time stays the consumer's job, and
`rootRotationOverlapSeconds` is not enforced here because it depends on trust-root state.

## Wire effect

This narrows the accepted wire set; no schema, limits value or record shape changes, and there is no
compatibility shim. Every current valid vector already satisfies the bound (manifest windows are
exactly 604800 seconds, the rollback directive 604700). Production trust roots are empty.

## Vectors

`vectors/endpoint-update-validity-boundaries.v1.json` (mirrored under `typescript/vectors/`) names
four cases, a manifest and a rollback directive each at the bound (accepted) and one second above
it (refused). Each language's test derives `expiresAt` from the valid vector's `issuedAt` plus its own
limits constant, so the vector holds no number.

## Consumer dispositions

- **Control plane:** re-validate. Any producer of a manifest or rollback directive must keep its window
  at or below `manifestValiditySeconds`; the Go decoders it uses now refuse longer ones. Repin required.
- **macOS agent:** in scope through the Swift decoder; repin required. The agent is the party the bound
  protects.
- **Agent core and Linux agent:** repin through their dependency pinning document; no behaviour of
  their own reads the field.

## Out of scope

Go decoder key strictness is a separate change (the exact-member checks for manifest and rollback directive).
