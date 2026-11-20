# Agent API origin clarification batch

Status: **scope frozen before schema/code changes** for BMC-0458 (public
agent-origin protocol cut), under root D201-39. This is a source contract cut,
not runtime, ingress, migration, enrollment or release authorization.

## Exact records and meaning

The existing `policy-trust-bootstrap:v2` record's `canonicalOrigin` is the one
explicitly locally provisioned agent API enrollment origin, retained in the
immutable signed enrollment binding. It is not browser console identity or an
instance identity substitute. Compare exact canonical bytes against that bound
context. A bootstrap response cannot select transport or establish a new trust
origin. Instance UUID remains the authority namespace.

The existing `device-enrollment:v2` claim response's `verificationUri` is a
browser destination. Its separate `approvalOrigin` trust input is LOCAL
configuration, not a wire field, not bootstrap authority, and never derived
from the response. Non-split deployments may provision equal API and approval
origins. Require the exact literal `/activate-device` path and one `code` query
locator bound to the claim; reject encoded path substitutions, additional or
duplicate query items, trailing/extra path segments, userinfo and fragments.
No arbitrary same-origin path, arbitrary response hostname, response-driven
trust, or accept-either-origin fallback is authorized.

Control-plane selection is configured DeviceOrigin when present, otherwise
PublicOrigin, followed by immutable independent instance agent-origin binding.
That is a configuration selection, not verification fallback. Never derive it
from request Host, forwarding headers or response URLs. Browser approval stays
on PublicOrigin. Old mismatching bootstrap entitlements refuse without rewriting
records, signed transport, digests or bindings. This is not revocation of old
sessions or already-pinned policy trust. Moving origin requires an explicitly
approved fresh enrollment ceremony; origin rotation is outside this batch.

## Wire, bounds and signature consequences

No schema, generated binding, wire shape, domain, frame order, protocol revision,
hashRevision, policy epoch or trust tuple changes. Bootstrap has no hashRevision.
A different origin changes the signed frame bytes, signature and transport digest;
old bytes must not be relabelled. Effective-policy and operation hashes do not
change. Existing numeric bounds remain solely in
`schema/effective-policy-limits.v1.json` (`canonicalOriginUtf8Bytes` and bootstrap
limits) and `schema/device-authentication-limits.v2.json`
(`verificationUriUtf8Bytes`). Preserve their enforcement and existing nonsplit
vectors. Add independently signed split-origin bootstrap evidence plus valid
signature/wrong-context negatives in Go, Swift and TypeScript. Mutation-red proof
is required where base equality checks already work; do not claim a base defect.

## Consumer dispositions and proof ownership

- Protocol Go strict decode, signed framing and signature: in scope. Export the
  existing canonical-origin predicate only as needed by consumers, without a new
  grammar. Signature verification alone does not authorize context; CP must
  compare persisted expected origin and all other enrollment coordinates.
- Protocol Swift bootstrap builder/verifier: in scope tests retain exact bound
  origin equality and signature verification. SwiftPM execution is root-only.
- Protocol TypeScript context validator and signature verifier: in scope tests
  exercise both separately. Browser origin is not alternative policy context.
- CP origin config, persistence, entitlement issuance/replay and browser claim
  producer: later root-owned implementation and exact-revision repin. Must prove
  immutable binding, exact replay, configured selection and Host independence;
  preserve PublicOrigin for approval and owner/browser identity.
- Agent local config, claim parser, signed binding, custodian and trust manager:
  later root-owned implementation and exact-revision repin. Must prove separate
  locally provisioned approval trust, exact path/query, immutable API origin,
  no fallback/repin/reset, and both enrollment flows.
- Agent poll/stream/reporting/update/policy transport: later root-owned behavioral
  revalidation on the bound API origin. No redirect/credential isolation change.
- CP browser TypeScript: no bootstrap runtime consumer; root web/build and console
  regressions must revalidate unaffected owner/browser PublicOrigin behavior.
- Policy envelopes, transitions, pinned state, ordinary authentication and
  receipts: structurally unaffected; existing cross-language conformance retained.

## Exclusions and gate boundary

No CP/agent source, repins, ingress, live operations, credentials, production
signing, release/tag or key changes. No new timer/bound or origin migration.
Apple asset/profile and execution/privilege surfaces are excluded. Local literal
non-production vector signing is conformance only. Refresh package/release
archives via `just release-prepare`. This lane runs Go/TypeScript and schema
checks only; root owns SwiftPM, the full protocol gate and guarded review.
Completion remains partial until those checks, both exact counted repins and
consumer-read proofs are recorded by root.
