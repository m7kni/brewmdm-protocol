# Repository boundary

## Decision

This repository is the Apache-2.0, language-neutral compatibility boundary
between BrewMDM implementations. It owns released wire definitions,
canonicalization rules, resource limits, fixed conformance vectors, and
deterministically generated consumer bindings.

The dependency direction is deliberately one way:

```text
m7kni/brewmdm-protocol
       ↑
brewmdm/control-plane     brewmdm/macos-agent
```

The protocol cannot import or encode AGPL application authority. The control
plane and agent consume an immutable protocol commit. They remain responsible
for transport authentication, tenant authority, persistence, source-data
collection, policy, operations, and deployment behavior.

## Released boundaries

Version 0.1 established normalized Homebrew inventory. Version 0.2 added device
enrollment and authentication. Version 0.3 adds device-key rotation,
owner-approved re-enrollment, public lifecycle receipts and replacement-session
wire shapes. Version 0.4 remains immutable historical evidence for
effective-policy v1. Version 1.0 adds instance-bound effective-policy v2,
policy-root bootstrap and transition schemas, canonical signed bytes, pure
verification/evaluation, cross-language vectors, and a Go conformance module.
Raw Homebrew parsing, tenant authority, replay
admission, persistence, key custody, policy activation, command results, update
manifests and public OpenAPI fragments remain outside this repository until
separately versioned.

Wave 4 publishes the email magic-link, invitation, and OIDC limit documents
through generated Go, Swift, and TypeScript bindings. Invitation idempotency
uses the existing Owner-mutation header contract: one visible ASCII key, with
the source-owned minimum and maximum bounds in `invitation-limits.v1.json`.

Endpoint-update delivery carries a closed failure vocabulary. A terminal outcome
names the stage and cause that produced a `failed`, and a separate refusal
request reports a pre-terminal refusal, so an assignment that is repeatedly
declining is distinguishable from one the device has not attempted. Both
vocabularies are the endpoint's own `BrewMDMEndpointLogCause` and
`BrewMDMEndpointLogStage` terms rather than a second vocabulary for the same
concepts, and neither carries free text, a path, an origin, or manifest material.

Agent diagnostics configuration is an unsigned, always-expiring document naming
the minimum severity each of the three endpoint components emits and persists.
It grants no authority, which is the whole reason it need not be signed; anything
that does grant authority belongs in the signed effective policy instead.

Both are frozen in `docs/protocol-batch-2026-08-10.md`, which also records what
was deliberately left out of them and why.

Endpoint-update package allocation is bounded from the dedicated limits source.
The ceiling is deliberately far above the current BrewMDM macOS-agent executable
payload, while remaining small enough to prevent a signed manifest from becoming
a generic installer-sized disk or download commitment. It is an envelope for a
realistic signed agent package and near-term growth, not a trust decision about
arbitrary macOS installers.
