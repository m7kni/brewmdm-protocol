# BrewMDM Protocol - JSON Schema contracts for open-source device management

[![CI](https://github.com/m7kni/brewmdm-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/m7kni/brewmdm-protocol/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-003f40)](LICENSE)
[![Schema: JSON Schema 2020-12](https://img.shields.io/badge/schema-JSON%20Schema%202020--12-003f40)](schema/)
[![Bindings: Go | Swift | TypeScript](https://img.shields.io/badge/bindings-Go%20%7C%20Swift%20%7C%20TypeScript-003f40)](docs/architecture.md)
[![Site: brewmdm.app](https://img.shields.io/badge/site-brewmdm.app-003f40)](https://brewmdm.app/)

Language-neutral **JSON Schema 2020-12** wire contracts, normative resource limits, fixed conformance vectors, and deterministically generated **Go, Swift, and TypeScript** bindings for [BrewMDM](https://brewmdm.app/) - the open-source, self-hosted MDM for Mac, iPhone and iPad. They define what the BrewMDM server and its device agents exchange.

This repository is the Apache-2.0 compatibility boundary shared by the AGPL control plane, shared agent core, and Apache-2.0 endpoint agents. **Application authority does not live here** - the protocol specifies wire shapes, byte-first ingress validation, canonical hashing, and proof construction, never tenant policy, authorisation, key custody, replay storage, or execution scheduling.

> **Pre-release boundary:** BrewMDM is pre-release and protocol revisions are immutable once consumed. Version `1.2.0` adds passive codecs for [paired enrolment reader proposal v1](docs/protocol-batch-2026-12-17-enrolment-reader-pair-proposal.md), alongside the `1.1.0` passive codecs for effective policy v11, reader capability candidate v9, and managed script v3 ([script policy contract](docs/protocol-batch-2026-12-16-script-authority.md)). Those codecs validate data without advertising a reader or enabling execution.
>
> Version `1.3.0` includes [confirmed enrolment reader selection](docs/protocol-batch-2026-12-20-enrolment-reader-selection.md) and [optional, bounded local command outcomes](docs/protocol-batch-local-command-outcomes.md). Neither adds execution authority.
>
> Version `1.4.0` lets a pre-authorised claim carry an optional [serial number and hardware UUID](docs/protocol-batch-2026-12-22-enrolment-presenter-identity.md). Both values are self-reported.
>
> Version `1.5.0` adds passive codecs for [one reader and one policy version](docs/protocol-batch-2026-12-22-combined-policy-reader.md) that carry expiring scripts, managed tap trust and evaluated group locks together. They do not advertise a reader or enable execution. It also adds [definition file scopes and receipts](docs/protocol-batch-2026-12-22-definition-file-readings.md), which let a Mac report the path, size and digest of reviewed files. A scope is not a command.
>
> Version `1.6.0` adds [signed script work](docs/protocol-batch-2026-12-22-script-work.md): one document for each Mac that lists every approved script it may run now, the run and status records its script runner returns, and the public policy key that the runner records. They are passive codecs. They do not advertise a runner or start a script.
>
> Version `1.7.0` adds three contracts. Nothing in it admits a Linux device.
>
> - [Licensed App Store items](docs/protocol-batch-2026-12-23-licensed-store-items.md) in the managed Mac catalogue, under a new schema version. Signed-package records do not change, and a Mac that sends older queries gets the same pages as before.
> - [Completion receipt v2 and local binding v5](docs/protocol-batch-2026-12-23-enrolment-receipt-and-binding.md), the enrolment records that name a device's platform and custody.
> - [Pre-authorised claim v3](docs/protocol-batch-2026-12-23-linux-token-enrolment.md), a token claim that names its platform, and the closed list of what the Linux signer may sign. A v2 claim still means macOS.
>
> Version `2.0.0` accepts [any macOS release in a bottle tag](docs/protocol-batch-2026-12-23-bottle-tags.md), and the tag `all`, in the Homebrew inventory. It removes the tag `x86_64_tahoe` and four limits that no consumer reads. It also adds [patcher progress receipt v2](docs/protocol-batch-2026-12-23-patcher-receipt-v2.md), which names the team that signed the installed app. A v1 receipt stays valid.
>
> Version `3.0.0` gives [sign-in starts a larger budget](docs/protocol-batch-2026-12-23-sign-in-start-budget.md), with its refill in milliseconds.
>
> Version `4.0.0` [removes the limits and contracts of local human sign-in](docs/protocol-batch-2026-12-23-local-sign-in-retirement.md), which no product feature uses.
>
> Version `4.1.0` adds [a failure category for a missing bottle](docs/protocol-batch-2026-12-24-missing-bottle-category.md) to the operation output summary.
>
> Version `4.2.0` adds reader candidate v11 for contained formula operations on Linux. Existing reader sets are unchanged.

> Version `5.0.0` [retires four browser authentication limits](docs/protocol-batch-2026-12-30-browser-auth-limits.md) from the generated APIs.

## Architecture and dependency boundary

The authoritative wire definition lives in [`schema/`](schema/) and [`vectors/`](vectors/). Generated code and handwritten strict decoders are consumer surfaces checked against the same fixed vectors - no implementation defines the wire format, and dependency direction is strictly one way:

![Protocol source, bindings and consumers. The authoritative source is the schema folder, with JSON Schema 2020-12 files and numeric limits, and the vectors folder, with valid, invalid and literal low-S ES256 signature fixtures. The schemas define the Go module, the SwiftPM package BrewMDMProtocol and the TypeScript package @brewmdm/protocol, and the vectors test all three. Consumers pin one protocol commit. The AGPL control plane uses the Go module. The shared agent core and the Apache-2.0 endpoint agents use the Swift package, and the endpoint agents also use the shared agent core. None of these consumers uses the TypeScript package.](docs/assets/diagrams/protocol-boundary.svg)

See [Repository boundary](docs/architecture.md) and [Compatibility policy](docs/compatibility.md) for revision and consumer rules.

## Protocol families

| Family | Scope | Reference |
| --- | --- | --- |
| Homebrew inventory v1 | Number-free canonical JSON (RFC 8785 subset), unpadded base64url SHA-256 content digests, metadata, and snapshot contracts (`urn:brewmdm:protocol:homebrew-inventory-{content,metadata,snapshot}:v1`) | [Canonicalization and validation](docs/canonicalization.md) |
| Device enrolment and authentication v1 | Interactive two-challenge enrolment (`urn:brewmdm:protocol:device-enrollment:v1`), P-256 / low-S ES256 framed proofs (`urn:brewmdm:protocol:device-authentication:v1`), and byte-oriented ingress limits | [Canonicalization and validation](docs/canonicalization.md) |
| Device lifecycle v1 | P-256 device key rotation, owner-approved re-enrolment, replacement sessions, and immutable public lifecycle receipts (`urn:brewmdm:protocol:device-lifecycle:v1`) | [Device lifecycle v1](docs/device-lifecycle-v1.md) |
| Effective policy and trust v2 | Instance- and device-bound signed policy envelopes, enrolment-bound policy-root bootstrap, pinned-root monotonic transition, and pure presence/admission evaluation (`urn:brewmdm:protocol:{effective-policy,policy-trust-bootstrap,policy-trust-transition}:v2`) | [Effective policy v2](docs/policy-v2.md) |
| Policy application acknowledgement v1 | Endpoint reporting for `applied`, `refused`, and `failed` outcomes without treating absence as failure | [Policy application acknowledgement v1](docs/policy-application-acknowledgement-v1.md) |
| Operation v1 | Closed remote-delivery vocabulary for typed Homebrew operation requests, immutable targeting, offers, HTTP receipts, output summaries, results, and local journal records | [Operation v1](docs/operation-v1.md) |
| Endpoint updates and passive v1.1 / v1.2 surfaces | Signed endpoint-update trust boundaries, pending native updates read, forwarded local Homebrew write policy, managed script authority, and paired enrolment reader proposals | [Endpoint update trust model](docs/endpoint-update-trust-model.md) |

Additional frozen batch notes for recent passive boundaries:

- [Pending native updates read](docs/protocol-batch-2026-12-15-pending-native-updates.md) keeps upcoming native work separate from notice receipts and dispatch authority.
- [Forwarded local Homebrew write policy](docs/protocol-batch-2026-12-15-forwarded-local-homebrew-writes.md) requires separate reader negotiation before a signed deny can be delivered.
- [Script policy contract](docs/protocol-batch-2026-12-16-script-authority.md) and [paired enrolment reader proposal v1](docs/protocol-batch-2026-12-17-enrolment-reader-pair-proposal.md) define passive validation surfaces with no active reader advertisement or execution authority.

## Proof framing and strict ingress

Device authentication v1 freezes two registered `(proof kind, method, route)` tuples:

- `enrollment-key-possession` - `POST /agent/v1/enrollment/complete`
- `device-session` - `POST /agent/v1/authentication/session` (response carries a newly issued bearer credential)

Enrolment proves key possession twice in order: claim creation supplies the pre-approval `enrollment-key-possession` challenge, and claim consumption supplies a fresh post-approval challenge whose proof completes enrolment. The two challenges are neither interchangeable nor reusable. Enrolment and re-enrolment remain the authority for accepting an initial policy root; a self-signature proves key possession only.

The signed envelope binds proof kind, challenge and identifiers, HTTP method, registered route, issuance and expiry timestamps, and body digest. Both TypeScript and Swift bindings consume [`vectors/valid/device-authentication-v1.json`](vectors/valid/device-authentication-v1.json) and [`vectors/invalid/device-authentication-v1.json`](vectors/invalid/device-authentication-v1.json), positively verifying genuine low-S ES256 signatures and proving that substituting any signed field - including proof-kind substitution in either direction - changes verification.

All byte-oriented decoders apply their normative `*-limits` bounds before UTF-8 and JSON parsing. They reject a BOM, malformed UTF-8, unpaired surrogates, duplicate decoded member names, unknown fields, invalid transport values, and non-registered proof tuples. Validation never repairs or normalises input.

## Consumption

BrewMDM consumers pin a released protocol by its **full 40-character Git commit object ID** and retain lockfile integrity. Git tags and releases are discovery metadata, not dependency authority. See [Compatibility policy](docs/compatibility.md) and [Release and supply-chain procedure](RELEASING.md).

- **Go** - require module `github.com/m7kni/brewmdm-protocol/go` pinned to the exact release revision in `go.mod`.
- **SwiftPM** - depend on this repository URL with `.revision("<full-40-char-commit>")` and the `BrewMDMProtocol` library product (never a floating branch or tag).
- **TypeScript** - install the committed [`artifacts/brewmdm-protocol-5.0.0.tgz`](artifacts/brewmdm-protocol-5.0.0.tgz) via `https://raw.githubusercontent.com/m7kni/brewmdm-protocol/<full-40-char-commit>/artifacts/brewmdm-protocol-5.0.0.tgz` with lockfile SHA-512 integrity. Root exports and fixed vector subpaths are documented in [`typescript/README.md`](typescript/README.md).

The `v0.1.0` through `v4.6.0` release lines remain immutable historical compatibility evidence at their exact release commits.

## Development

Requirements:

- Node.js and pnpm as pinned in [`.node-version`](.node-version) and [`package.json`](package.json) (`pnpm` via Corepack)
- Just `1.59.0`
- Swift `6.2` or newer
- Go `1.26` or newer

```bash
corepack enable
just setup
just check
```

Do not edit generated files directly. Change the language-neutral source under `schema/`, update fixed vectors under `vectors/`, regenerate every binding (`just gen`), update handwritten strict decoders and conformance tests, and refresh the active release checksum manifest (`just release-prepare`, or `node scripts/prepare-release.mjs` for documentation-only edits).

## About BrewMDM

[BrewMDM](https://brewmdm.app/) is an open-source, self-hosted MDM for Mac, iPhone and iPad with Homebrew management built in. It is pre-release. See [what is built and what is planned](https://brewmdm.app/features/) and the [other BrewMDM repositories](https://github.com/brewmdm).

## Security and licence

Report vulnerabilities through [SECURITY.md](SECURITY.md).

Copyright 2026 BrewMDM contributors. Licensed under the Apache License 2.0 - see [LICENSE](LICENSE) and [NOTICE](NOTICE).
