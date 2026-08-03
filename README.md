# BrewMDM Protocol

This repository is the language-neutral source for independently consumable
BrewMDM wire contracts. Version 0.4.0 retains the normalized Homebrew inventory
and v1 device enrollment, authentication, and lifecycle contracts, and adds the
immutable effective-policy v1 trust, signed-envelope, evaluator, bootstrap, and
transition surface shared by the AGPL control plane and Apache-2.0 macOS agent.

The authoritative source is JSON Schema 2020-12 under `schema/`. TypeScript and
Swift bindings are generated deterministically and checked against the same
fixed vectors. Neither implementation defines the wire format.

## Version 0.4.0 surface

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
  pinned-root transition: `urn:brewmdm:protocol:effective-policy:v1`,
  `urn:brewmdm:protocol:policy-trust-bootstrap:v1`, and
  `urn:brewmdm:protocol:policy-trust-transition:v1`.
- Canonical JSON for the number-free inventory schema subset, SHA-256 content
  digests encoded as unpadded base64url, byte-oriented ingress limits, and
  duplicate-member rejection.
- Strict byte-oriented TypeScript and Swift enrollment/authentication transport
  decoders, plus literal, hand-derived authentication signed-byte vectors.

Device authentication has exactly two registered `(proof kind, method, route)`
tuples:

- proof kind `enrollment-key-possession`, method `POST`, route
  `/agent/v1/enrollment/complete`;
- proof kind `device-session`, method `POST`, route
  `/agent/v1/authentication/session`; its response carries a newly issued
  32-byte bearer credential.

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

The enrollment decoder applies its 16,384-byte bound and the authentication
decoder its 8,192-byte bound before strict UTF-8 and JSON decoding. Both reject
a BOM, malformed UTF-8, unpaired surrogates, duplicate decoded member names,
unknown fields, invalid transport values, and non-registered proof tuples.

Application authority does not live here. Tenant, membership, session,
recovery, WebAuthn, persistence, policy, operation, approval, and deployment
semantics remain in their implementation repositories. The protocol specifies
wire shapes and proof construction, not authorization or replay-storage policy.
The lifecycle proof framing, exact registrations, closed messages and public
receipt shapes are documented in
[`docs/device-lifecycle-v1.md`](docs/device-lifecycle-v1.md).
The policy package grammar, number-free canonical payload, two-byte framed
signed envelopes, literal low-S vectors, trust transition, monotonic state and
presence/admission-only evaluator are documented in
[`docs/policy-v1.md`](docs/policy-v1.md). Enrollment and re-enrollment remain
the authority for accepting an initial root; a self-signature proves possession
only.

## Development

Requirements:

- Node 24.18.0
- pnpm 11.18.0 through Corepack
- Swift 6.1 or newer

```bash
corepack enable
pnpm install --frozen-lockfile
pnpm check
```

Do not edit generated files directly. Change the language-neutral source,
update fixed vectors, regenerate both language bindings, and run the complete
gate.

## Consumption

BrewMDM implementation repositories pin a released protocol by its full Git
commit object ID and retain package-lock integrity. Tags and releases are
discovery metadata, not dependency authority. See
[`docs/compatibility.md`](docs/compatibility.md) and
[`docs/releases.md`](docs/releases.md).

TypeScript consumers install the committed
`artifacts/brewmdm-protocol-0.4.0.tgz` through a
`raw.githubusercontent.com/brewmdm/protocol/<full-commit>/...` URL. The
package's root export provides inventory and strict device transport/
authentication APIs; its fixed vector subpaths are listed in
[`typescript/README.md`](typescript/README.md). SwiftPM consumers use this
repository URL with an exact revision and the `BrewMDMProtocol` product. Neither
lane uses a floating branch or tag.

The v0.1.0 through v0.3.0 release lines remain historical compatibility
evidence; new consumers should use v0.4.0.

## Licence

Copyright 2026 BrewMDM contributors. Licensed under the Apache License 2.0; see
[LICENSE](LICENSE) and [NOTICE](NOTICE).
