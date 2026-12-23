---
kind: explanation
reader: integrator
---

# Repository boundary

## Decision

This repository is the Apache-2.0, language-neutral compatibility boundary
between BrewMDM implementations. It owns released wire definitions,
canonicalization rules, resource limits, fixed conformance vectors, and
deterministically generated consumer bindings.

The dependency direction is deliberately one way:

```text
control plane -> protocol
endpoint agents -> protocol
endpoint agents -> shared agent core -> protocol
```

The arrows point from consumer to dependency. The protocol defines what a proof
binds and how to verify it. It does not decide whether to admit a request,
trust a new key or store a private key. For example, a policy bootstrap
self-signature proves possession of the root key; accepting it as an initial
trust root still depends on the caller's enrolment context. See
[Effective policy v2](policy-v2.md).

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

The protocol publishes the email magic-link, invitation, and OIDC limit documents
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

Agent diagnostics configuration is unsigned because it selects a minimum
severity without granting authority. The endpoint reverts to its built-in
default at `expiresAt` or when it cannot fetch or decode the configuration.
Read the configuration schema and its limits file in `schema/` at the pinned
revision for the wire record and its validity bound.

The original batch notes (`docs/protocol-batch-2026-08-10.md`) in the protocol
repository record the design of these surfaces. Use the pinned schemas and
validators for the current contract.

Endpoint-update package allocation is bounded from the dedicated limits source.
The ceiling is deliberately far above the current BrewMDM macOS-agent executable
payload, while remaining small enough to prevent a signed manifest from becoming
a generic installer-sized disk or download commitment. It is an envelope for a
realistic signed agent package and near-term growth, not a trust decision about
arbitrary macOS installers.
