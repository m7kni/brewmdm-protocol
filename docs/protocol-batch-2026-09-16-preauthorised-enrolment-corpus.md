# Protocol batch corpus - one-use pre-authorised enrolment, 2026-09-16

Companion to `protocol-batch-2026-09-16-preauthorised-enrolment.md`. That document freezes the wire
contract; this one freezes the shared corpus that proves it, and is the seam the Go, Swift and
TypeScript codecs are written against. Read it before writing a codec or extending the vectors.

## The four wire rules the message schemas cannot carry

1. **Exact-key closure on every branch.** Every pre-authorised object is closed in both directions:
   an unknown member, a missing required member and a `null` in place of an absent optional member
   are all refused. This includes the response branches and `preauthorizedClaimCreated`, including
   where it is nested inside a `reserved-live` continuation. An absent optional member is absent, never
   `null`, and the closed continuation and repair schemas forbid `{}` so a zero-length frame 17 or 18
   is unambiguous.
2. **`keyFingerprint` equals SHA-256 of the decoded public key.** The supplied fingerprint is checked
   against the 65-byte P-256 point the same message carries, on requests and on responses. JSON
   Schema cannot express this, so every decoder enforces it and the corpus marks those cases
   `layer: "decoder"`.
3. **`proposedDeviceName` is bounded by the `deviceName` limit.** The bound is
   `deviceNameUtf8Bytes` in `schema/device-authentication-limits.v2.json` and nowhere else. Empty is
   refused as well as over-long.
4. **A frame vector decodes and re-encodes to the same bytes.** Each frame is a two-byte unsigned
   big-endian length followed by exactly that many bytes. Reject a declared length that exceeds the
   remaining input, a trailing byte or trailing frame, a frame count other than 16 for a request or
   19 for a response, and a frame whose content width is wrong for its position (frames 1 and 2 are
   one byte, frame 16 of a response is eight). Frames 14, 17 and 18 carry RFC 8785 canonical JSON, so
   re-encoding the decoded value must reproduce the frame's bytes exactly.

The epoch range is `1` through `maximumSafeInteger` and is **not** the Unix-seconds range. Do not
reuse a `unixSeconds` validator for `trustedResponseSigningEpochs` or `signingKeyEpoch`: it caps at
`maximumUnixSeconds` and would silently narrow the contract.

## Corpus files

- `vectors/valid/preauthorised-enrolment-v2.json` - 25 accepted cases.
- `vectors/invalid/preauthorised-enrolment-v2.json` - the rejected cases, each naming its class and
  the layer that must refuse it.
- `schema/preauthorised-enrolment-v2.conformance.test.mjs` - the schema-level proof.

Both files are copied verbatim into the TypeScript package as
`vectors/preauthorised-enrolment-v2.json` and `vectors/preauthorised-enrolment-invalid-v2.json`.

## Shape of an accepted case

The valid file carries `requestDomains`, `responseDomain`, `routes`, `requestFrameCount`,
`responseFrameCount` and `keys`, then `cases`. Each case is:

| Member | Meaning |
| --- | --- |
| `id` | Stable identifier; invalid cases address it through `base`. |
| `schema` | The `$id` the message validates against. |
| `branch` | The `$defs` name, or the approval branch's `approvalSource`. |
| `signed` | `request`, `response`, or `none` for the unsigned claim and approval branches. |
| `message` | The complete message object, including its `signature` or `serverSignature`. |
| `frames` | Each frame's contents as unpadded base64url, by position. Absent when `signed` is `none`; a zero-length frame is the empty string. |
| `signedBytesHex` | The concatenated length-prefixed frames, hex. |
| `signedBytesSha256Hex` | SHA-256 of those bytes. |
| `signingPublicKey` | The device key for a request, the response signer's key for a response. |
| `signature` | A genuine canonical low-S P1363 ES256 signature over `signedBytesHex`. |

Signatures are real and verify. A codec proves substitution resistance against them; it does not
regenerate them.

## Shape of a rejected case

Each case carries `id`, `class`, `layer`, `operation` and the fields its operation needs.

`operation` is one of:

| Operation | Fields | What the codec must prove |
| --- | --- | --- |
| `reject-message` | `base`, `patch` | Apply the patch to the base case's `message`; the strict decoder refuses the result. |
| `reject-raw` | `rawHex` | The strict decoder refuses exactly these bytes. |
| `reject-signed-bytes` | `base`, `framePosition`, `signedBytesHex` | The base case's signature does not verify over these bytes under its `signingPublicKey`. |
| `reject-frames` | `signedBytesHex` | Parsing these bytes as a frame vector fails before any signature check. |
| `reject-signature` | `base`, `signature` | Substituting this signature into the base case fails verification. |
| `reject-public-key` | `base`, `publicKey` | This value is refused as a validated 65-byte P-256 point. |

A `patch` is an array of steps. Each step has a `path`, an array of member names addressing a
possibly nested object, and either `remove: true` or a replacement `value`.

`layer` says which stage must refuse the case, and the schema conformance test asserts the boundary
in both directions so a rule cannot quietly migrate:

- `predecode` - the bytes never reach the schema: invalid UTF-8, a duplicate decoded member name, a
  non-object root, a non-canonical integer form, trailing bytes.
- `schema` - JSON Schema alone refuses the parsed value.
- `decoder` - the value satisfies the schema; only the strict decoder's semantic rules refuse it.
  Today this is exactly the fingerprint equality rule and the strictly-decreasing epoch order.
- `codec` - neither the schema nor the decoder sees it: the dedicated frame codec, the signature
  validator or the public-key validator refuses it.

## Rejection classes

`duplicate-epochs`, `duplicate-member`, `epoch-out-of-range`, `extra-member`,
`fingerprint-mismatch`, `frame-substitution`, `high-s-signature`, `invalid-point`,
`invalid-signature`, `missing-member`, `name-over-limit`, `noncanonical-encoding`,
`noncanonical-epoch-bytes`, `noncanonical-json`, `null-member`, `unsorted-epochs`,
`unvalidated-continuation`, `unvalidated-repair`, `wrong-branch`, `wrong-domain`,
`wrong-frame-count`, `wrong-frame-width`, `wrong-length`, `wrong-route-mode`.

The vocabulary is closed: `rejectionClasses` in the invalid file is the whole list, every case's
class is a member of it, and every member has at least one case. Adding a class means adding it
there first.

## Error surface per language

A refusal is opaque and uniform. Do not add a pre-authorised error case, and do not report which
member or frame failed.

| Language | Surface |
| --- | --- |
| Go | `deviceauthv2.ErrInvalidProtocol`, matched with `errors.Is`. It deliberately collapses predecode, schema and semantic failure into one sentinel. |
| Swift | `DeviceAuthenticationProtocolError.invalidTransport` is thrown for a refused message. The predecode stage keeps its existing `invalidJSON`, `duplicateKey` and `limitExceeded` cases. |
| TypeScript | `DeviceAuthenticationV2ProtocolError` is thrown with `code: "invalid-transport"`. The predecode stage keeps `"invalid-json"`, `"duplicate-key"` and `"limit-exceeded"`. |

## What the corpus deliberately does not carry

No private key material: every case is verified with the public keys the file carries. No server
persistence record, audit name, HTTP status, header or timing class; those are BMC-0117
implementation and are proved there, not here. No live proof of the response signer, the signed
package key pins, the helper trust store or epoch retirement.
