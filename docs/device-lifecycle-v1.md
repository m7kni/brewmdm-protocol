---
kind: reference
reader: integrator
---

# Device lifecycle v1

Device lifecycle v1 is the protocol added by the immutable v0.3.0 release. It
defines P-256 proof bytes and closed JSON messages for device-key rotation,
owner-approved re-enrollment, lifecycle receipts, and replacement sessions. It
does not grant tenant authority, decide replay, link devices from metadata, or
define key-custody persistence.

## Signed envelope

The signing domain is `brewmdm.device-lifecycle`. A signed envelope contains
exactly 17 frames. Each frame is prefixed by its unsigned two-byte big-endian
length, and no bytes may follow the final frame.

| Frame | JSON member | Framed value |
| --- | --- | --- |
| 1 | — | ASCII domain `brewmdm.device-lifecycle` |
| 2 | `protocolVersion` | one byte, `0x01` |
| 3 | `proofKind` | exact ASCII proof kind |
| 4 | `challenge` | 32 decoded bytes |
| 5 | `challengeId` | 16 UUID bytes in network order |
| 6 | `operationId` | 16 rotation-ID or claim-ID bytes |
| 7 | `deviceId` | 16 UUID bytes |
| 8 | `currentKeyId` | 16 UUID bytes |
| 9 | `newKeyId` | 16 UUID bytes |
| 10 | `expectedAuthorityVersion` | unsigned big-endian 64-bit integer |
| 11 | `expectedGeneration` | unsigned big-endian 64-bit integer |
| 12 | `proposedKeyFingerprint` | 32 decoded bytes |
| 13 | `method` | ASCII `POST` |
| 14 | `registeredRoute` | exact registered route template |
| 15 | `issuedAt` | PostgreSQL-issued Unix seconds as unsigned big-endian 64-bit |
| 16 | `expiresAt` | PostgreSQL expiry Unix seconds as unsigned big-endian 64-bit |
| 17 | `bodyDigest` | SHA-256 of the exact stored initiation bytes |

UUID JSON values are canonical lowercase strings. Authority versions and
generations are structurally non-negative JavaScript-safe integers, including
zero for every proof kind; PostgreSQL business authority decides which values
are valid for a particular device state. Timestamps are non-negative and no
later than `253402300799`. A challenge expires exactly 300 seconds after it is
issued, and freshness is the half-open interval `issuedAt <= now < expiresAt`.

The public-key fingerprint is always
`base64url(SHA-256(exact 65-byte uncompressed SEC1 proposed public key))`.
Callers never supply a separate fingerprint at initiation.

## Proof registrations

| Proof kind | Signing key | Registered route |
| --- | --- | --- |
| `device-key-rotation-authorize` | current active key | `POST /agent/v1/device-key-rotation/complete` |
| `device-key-rotation-possession` | proposed new key | `POST /agent/v1/device-key-rotation/complete` |
| `device-re-enrollment-possession` | proposed new key | `POST /agent/v1/re-enrollment/complete` |
| `device-re-enrollment-completion` | proposed new key | `POST /agent/v1/re-enrollment/complete` |

Rotation returns two different challenges and challenge IDs. Every other
signed field must be byte-for-byte identical. Their body digest covers the
exact strict `device-key-rotation-initiation` bytes, including its message and
version discriminators, and never either completion signature.

Pre-approval re-enrollment possession is tenant-neutral. `deviceId` and
`currentKeyId` are the zero UUID and the expected authority version and
generation are zero. After exact owner selection, the completion challenge
contains the selected `DeviceId`, latest current key ID, and the owner-observed
authority version and generation. Both stages keep the claim operation ID,
reserved new key ID, proposed-key fingerprint, and digest of the exact strict
`device-re-enrollment-initiation` bytes.

## Cryptography and encoding

- Public keys are exact 65-byte uncompressed SEC1 P-256 points.
- Signatures are exact 64-byte IEEE-P1363 `r || s` values using ES256/SHA-256.
- Both scalar components are in `1..<P-256 order`; `s` must be low-S.
- Public keys, signatures, challenges, fingerprints, digests, tokens, and
  credentials use canonical unpadded base64url.
- DER signatures, compressed/off-curve keys, padded or non-canonical base64url,
  malformed frames, and trailing bytes are rejected.

## Closed JSON messages

`schema/device-lifecycle.v1.schema.json` is the language-neutral closed schema.
The TypeScript and Swift decoders accept only these message discriminators:

- rotation: `device-key-rotation-initiation`,
  `device-key-rotation-challenges`, `device-key-rotation-completion`,
  `device-key-rotation-result`, and `device-revocation-result`;
- re-enrollment: `device-re-enrollment-initiation`,
  `device-re-enrollment-claim-created`, `device-re-enrollment-possession`,
  `device-re-enrollment-challenge`, `device-re-enrollment-completion`, and
  `device-re-enrollment-result`;
- nested proof challenges use `proof-challenge`, and replacement sessions use
  the existing closed `device-session` shape.

The rotation challenge response contains `authorizeProof` and
`possessionProof`. Rotation completion submits the corresponding strict
`proofKind`, `challengeId`, and `signature` objects. Re-enrollment claim
creation contains the tenant-neutral `possessionProof`; the later challenge
contains `completionProof`.

A re-enrollment claim expires exactly 600 seconds after the `issuedAt` value of
the possession proof returned in the same `device-re-enrollment-claim-created`
message. The schema records this cross-field semantic rule and both language
codecs enforce it.

Claim credentials are HTTP headers only. They do not appear in lifecycle JSON,
signed frames, vectors, receipts, logs, or ordinary configuration. Claim
authentication uses `BrewMDM-Claim-Id` and `Authorization: BrewMDM-Claim
<canonical-base64url-secret>`; replay and tenant authority remain control-plane
concerns.

Successful first completion returns a nested immutable receipt,
`credentialState: "issued"`, and one `device-session`. Exact replay returns the
same receipt with `credentialState: "not-reissued"` and has no `session`
member. Active receipts contain only schema version, device ID, old/new key
IDs, generation, authority version, commit timestamp, and `publicState:
"active"`. Revocation receipts omit a new key ID and use `publicState:
"revoked"`.

## Strict ingress

Rotation JSON is limited to 8,192 bytes and re-enrollment JSON to 16,384 bytes.
Both codecs reject invalid UTF-8, a BOM, duplicate decoded keys, non-scalar
Unicode, unknown members, more than eight container levels, and more than
4,096 aggregate JSON nodes before semantic decoding. Initiation messages
contain only their discriminator, protocol version, and proposed public key.
Metadata and caller-selected tenant or device identifiers are not members.
Verification URIs use the existing v0.2 rule: they begin with `https://`, have
at least one following UTF-8 byte, fit within 2,048 UTF-8 bytes, and contain no
Unicode scalar at or below U+0020 or in U+007F through U+009F.

The shared valid vectors contain four genuine P-256 signatures and literal
signed bytes. Invalid vectors cover framing, DER/high-S/padding/off-curve
cryptography, wrong keys, proof-stage/route/body/version/generation/fingerprint
substitutions, timestamps, and raw-ingress boundaries. They prove codec and
substitution binding only; replay, races, authorization, and persistence are
outside this protocol.
