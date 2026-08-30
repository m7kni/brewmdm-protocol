# Protocol batch — formula version-lock visibility, 2026-08-29

## Status and revision boundary

This document freezes the protocol-only BMC-0141 slice before any schema or binding changes. It cuts
`effective-policy:v3`, a strict visibility manifest, and a device-identity-signed application
receipt. The assignment is advisory desired-state evidence: it permits comparison of inventory with
a frozen formula closure and grants no installation, removal, upgrade, downgrade, admission, or
artifact authority.

Adding the assignment to `effective-policy:v2` is forbidden. The existing macOS v2 decoder tolerates
unknown payload members and could therefore apply package-presence policy while silently ignoring
version intent. A consumer must select the v3 outer contract and advertise
`version-locking-visibility/v1`; otherwise it refuses the complete v3 policy. The v2 schema, bytes,
types, and APIs remain unchanged and reject the v3 schema identifier, protocol version, and payload
revision.

## Effective-policy v3 assignment

V3 preserves every v2 envelope, payload, signature, and bound except for the three revision
constants and one optional payload member, `versionLockAssignment`. When present, that member is a
closed object containing exactly:

| Member | Frozen contract |
|---|---|
| `schemaId` | `urn:brewmdm:protocol:version-lock-assignment:v1`. |
| `schemaVersion` | Integer `1`. |
| `semantic` | `advisory-desired-state`. |
| `requiredConsumerCapability` | `version-locking-visibility/v1`. |
| `effectiveRevision` | The enclosing policy's non-zero effective revision. |
| `manifestDigest` | Lowercase hexadecimal SHA-256 of the canonical manifest. |
| `snapshotId` | The manifest snapshot identifier. |
| `issuedAt` | RFC 3339 timestamp with an explicit offset. |

The enclosing effective-policy signature covers the assignment through the existing canonical
payload digest. The assignment has no second signature or key lifecycle. A v3 consumer lacking the
required capability refuses the whole policy and reports a signed `refused` receipt; it never
applies the v2-compatible subset.

## Visibility manifest

`urn:brewmdm:protocol:version-lock-visibility-manifest:v1` is a closed record with
`schemaId`, `schemaVersion`, `manifestId`, `createdAt`, `generatorVersion`,
`brewfileSourceDigest`, `snapshot`, `platforms`, and `formulae`. `snapshot` contains exactly `id`
and a lowercase 40-character `tapCommit`. Platforms contain exactly `{os, architecture}` where
`os` is `macos` and architecture is `arm64` or `x86_64`. Formulae contain exactly `identity`,
`version`, `revision`, `dependencies`, and `bottles`. Bottle records contain exactly `os`,
`architecture`, `tag`, and lowercase hexadecimal upstream `sha256`.

Canonical manifest JSON is UTF-8 with no insignificant whitespace, object keys sorted by Unicode
code point, and the ordinary JSON escapes for control characters, quote, and backslash. Protocol
strings are restricted to printable ASCII, so no Unicode normalization or encoder-specific escaping
can change the bytes. Before encoding, platforms sort by `os/architecture`, formulae by identity,
dependencies lexicographically, and bottles by `os/architecture/tag`. Those arrays are duplicate
free. Every dependency names another formula in the same manifest, every formula has exactly one
bottle for every declared platform, and no undeclared platform bottle is permitted. The manifest
digest is lowercase hexadecimal SHA-256 of those canonical bytes.

The manifest contains no artifact-closure reference, bottle bytes, custody assertion, download URL,
mirror authority, enforcement semantic, operation authority, or installation result. Unknown fields
are refused at every nesting level; in particular, adding one of those excluded concepts cannot be
silently interpreted as visibility data.

## Signed application receipt

`urn:brewmdm:protocol:version-lock-application-receipt:v1` is a closed record containing:

- `schemaId`, protocol version `1`, lowercase UUID `instanceId`, lowercase UUID `deviceId`;
- lowercase UUID `deviceKeyId`, unpadded base64url 32-byte `deviceKeyFingerprint`, and non-zero
  `deviceAuthorityVersion`, binding the enrolled device identity used to sign;
- lowercase UUID `receiptId`, non-zero `effectiveRevision`, and lowercase hexadecimal 32-byte
  `manifestDigest`;
- terminal `outcome`: `applied`, `refused`, or `failed`; `reason` is absent for `applied` and is a
  non-empty printable-ASCII string for `refused` and `failed`;
- RFC 3339 `occurredAt`; and
- closed `signature` containing purpose `version-lock-application-receipt-v1`, domain
  `brewmdm version-lock-application-receipt v1`, algorithm `p256-sha256-p1363`, and an unpadded
  base64url 64-byte low-S IEEE-P1363 value.

The signer is the endpoint's already-enrolled P-256 device identity. There is no Ed25519 key and no
second receipt-key lifecycle. Verification additionally requires the named key ID, fingerprint, and
authority version to equal the authenticated endpoint's active enrolled identity.

The signature covers SHA-256 over one fixed framed preimage. Each of the following 13 frames is
prefixed by its unsigned two-byte big-endian byte length, in this order:

1. ASCII domain;
2. one byte protocol version;
3. raw 16-byte instance UUID;
4. raw 16-byte device UUID;
5. raw 16-byte device-key UUID;
6. raw 32-byte decoded device-key fingerprint;
7. eight-byte big-endian device-authority version;
8. raw 16-byte receipt UUID;
9. eight-byte big-endian effective revision;
10. raw 32-byte decoded manifest digest;
11. ASCII outcome;
12. UTF-8 reason, or the empty frame for `applied`;
13. ASCII occurrence timestamp.

ECDSA verification hashes those framed bytes with SHA-256 and accepts only a canonical 64-byte P1363
`r || s` signature with `0 < r,s < n` and `s <= n/2`. Exact receipt replay is idempotent. Reuse of a
receipt ID with different signed content is a conflict. Inventory, policy delivery, or a session
heartbeat cannot substitute for this receipt.

## Bounds and strict ingress

`schema/version-lock-visibility-limits.v1.json` is the sole numeric authority. It freezes protocol
version 1; manifest ingress 1 MiB; receipt ingress 16 KiB; nesting depth 8; 16,384 aggregate JSON
nodes; safe integers through 9,007,199,254,740,991; two-byte frame lengths; eight-byte unsigned
integer frames; 16-byte UUIDs; 32-byte digests; 64-byte signatures; two platforms; 8,192 formulae;
8,192 dependencies per formula; two bottles per formula; 229-byte identities; 8,192-byte version,
snapshot, generator, and bottle-tag strings; and a 4,096-byte reason.

Raw decoders reject invalid UTF-8, oversize or over-deep input, aggregate-node overflow, duplicate
members including escaped-name duplicates, unknown or missing members, trailing JSON, noncanonical
unsigned integers, invalid identifiers/digests/timestamps/signatures, invalid outcome-dependent
reason presence, noncanonical array order, duplicates, incomplete closure, and assignment/revision
mismatch. Schema validation alone is not acceptance; Go, Swift, and TypeScript strict codecs enforce
the semantic and framing rules from the shared limits.

## Consumer dispositions and exclusions

- Go/control-plane: this cut supplies strict types, manifest canonicalization, receipt framing and
  verification. Production, storage, routes, and policy selection remain BMC-0141 consumer work.
- Swift/macOS-agent: this cut supplies strict v3 decoding, unsupported-capability refusal, manifest
  validation, receipt framing, and P-256 verification primitives. Application, persistence, and
  transmission remain consumer work.
- TypeScript: this cut supplies the same strict contract for tooling and fixtures; the console does
  not infer application from inventory.

This batch excludes artifact closure, bottle custody or bytes, enforcement, consumer integration,
database schema, deployment, and production release dispatch. A consumer repin proves compilation,
not that the consumer reads or emits these records.

## Release and hash consequences

The document, schemas, limits, vectors, generated surfaces, strict codecs, package exports, and
release archive move together in one immutable protocol revision. `just release-prepare` refreshes
the package and release checksums after all released inputs are present. Existing v2 generated bytes
and APIs must reproduce unchanged.
