# BrewMDM Protocol

This repository is the language-neutral source for independently consumable
BrewMDM wire contracts shared by the AGPL control plane and Apache-2.0 macOS agent.
Version 1.1.0 includes passive codecs for effective policy v11, reader capability
candidate v9 and managed script v3. Those codecs validate policy data without
advertising a reader or enabling execution. See the
[script policy contract](docs/protocol-batch-2026-12-16-script-authority.md).

The authoritative source is JSON Schema 2020-12 under `schema/`. TypeScript,
Swift, and Go bindings are generated deterministically and checked against the
same fixed vectors. No implementation defines the wire format.

## Foundational protocol contracts

- Homebrew inventory v1: `urn:brewmdm:protocol:homebrew-inventory-content:v1`,
  `urn:brewmdm:protocol:homebrew-inventory-metadata:v1`, and
  `urn:brewmdm:protocol:homebrew-inventory-snapshot:v1`.
- Interactive device enrollment v1:
  `urn:brewmdm:protocol:device-enrollment:v1`.
- P-256 device authentication v1:
  `urn:brewmdm:protocol:device-authentication:v1` and its fixed ingress limits.
- P-256 device key rotation, owner-approved re-enrollment and immutable public
  lifecycle receipts: `urn:brewmdm:protocol:device-lifecycle:v1`.
- Immutable effective policy, enrollment-bound policy-root bootstrap and
  pinned-root transition: `urn:brewmdm:protocol:effective-policy:v2`,
  `urn:brewmdm:protocol:policy-trust-bootstrap:v2`, and
  `urn:brewmdm:protocol:policy-trust-transition:v2`.
- Typed Wave 3 operation request, immutable targeting, offer, HTTP receipt,
  output-manifest, result and endpoint-journal contracts. See
  [`docs/operation-v1.md`](docs/operation-v1.md).
- Canonical JSON for the number-free inventory schema subset, SHA-256 content
  digests encoded as unpadded base64url, byte-oriented ingress limits, and
  duplicate-member rejection.
- Strict byte-oriented TypeScript and Swift enrollment/authentication transport
  decoders, plus literal, hand-derived authentication signed-byte vectors.
- Go framing bindings for effective-policy and policy-trust v2 conformance.

Device authentication has exactly two registered `(proof kind, method, route)`
tuples:

- proof kind `enrollment-key-possession`, method `POST`, route
  `/agent/v1/enrollment/complete`;
- proof kind `device-session`, method `POST`, route
  `/agent/v1/authentication/session`; its response carries a newly issued
  bearer credential.

Enrollment proves possession twice, in order. Claim creation carries the first
pre-approval `enrollment-key-possession` challenge; after owner approval, claim
consumption supplies a fresh challenge whose proof completes enrollment. The
two challenges are not interchangeable or reusable.

The signed envelope binds its proof kind, challenge and IDs, method, registered
route, issuance and expiry times, and body digest. Both bindings consume
`vectors/valid/device-authentication-v1.json` and
`vectors/invalid/device-authentication-v1.json`; the valid file fixes literal
framed bytes, signed-byte digests, and distinct genuine low-S ES256 signatures
for both tuples. TypeScript and Swift positively verify both signatures and
prove that every signed field, including proof-kind substitution in either
direction, changes the verification result. The invalid vectors also cover
strict encoding, raw ingress, key, signature, and envelope rejection.

The enrollment and authentication decoders apply their normative limits before
strict UTF-8 and JSON decoding. Both reject
a BOM, malformed UTF-8, unpaired surrogates, duplicate decoded member names,
unknown fields, invalid transport values, and non-registered proof tuples.

Application authority does not live here. Tenant, membership, session,
recovery, WebAuthn, persistence, policy, operation, approval, and deployment
semantics remain in their implementation repositories. The protocol specifies
wire shapes and proof construction, not authorization or replay-storage policy.
The lifecycle proof framing, exact registrations, closed messages and public
receipt shapes are documented in
[`docs/device-lifecycle-v1.md`](docs/device-lifecycle-v1.md).
The policy package grammar, number-free canonical payload, framed
signed envelopes, literal low-S vectors, trust transition, monotonic state and
presence/admission-only evaluator are documented in
[`docs/policy-v2.md`](docs/policy-v2.md). Enrollment and re-enrollment remain
the authority for accepting an initial root; a self-signature proves possession
only.

The [pending native updates read](docs/protocol-batch-2026-12-15-pending-native-updates.md)
keeps upcoming native work separate from notice receipts and dispatch authority.
The [forwarded local Homebrew write policy](docs/protocol-batch-2026-12-15-forwarded-local-homebrew-writes.md)
requires separate reader negotiation before a signed deny can be delivered.

## Development

Requirements:

- Node and pnpm as pinned in `.node-version` and `package.json` `packageManager` (pnpm through Corepack)
- Just 1.59.0
- Swift 6.2 or newer
- Go 1.26 or newer

```bash
corepack enable
just setup
just check
```

Do not edit generated files directly. Change the language-neutral source,
update fixed vectors, regenerate every binding, and run the complete gate.

## Consumption

BrewMDM implementation repositories pin a released protocol by its full Git
commit object ID and retain package-lock integrity. Tags and releases are
discovery metadata, not dependency authority. See
[`docs/compatibility.md`](docs/compatibility.md) and
[`docs/releases.md`](docs/releases.md).

TypeScript consumers install the committed
`artifacts/brewmdm-protocol-1.1.0.tgz` through a
`raw.githubusercontent.com/m7kni/brewmdm-protocol/<full-commit>/...` URL. The
package's root export provides inventory and strict device transport/
authentication APIs; its fixed vector subpaths are listed in
[`typescript/README.md`](typescript/README.md). SwiftPM consumers use this
repository URL with an exact revision and the `BrewMDMProtocol` product. Neither
lane uses a floating branch or tag. Go consumers use the `go` module directory
at that same exact revision.

The v0.1.0 through v1.0.0 release lines remain historical compatibility
evidence at their exact release commits.

## Licence

Copyright 2026 BrewMDM contributors. Licensed under the Apache License 2.0; see
[LICENSE](LICENSE) and [NOTICE](NOTICE).
