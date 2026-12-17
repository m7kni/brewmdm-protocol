# Paired enrolment reader proposal v1

This batch freezes the passive Mac paired proposal and how it binds to an existing v1 enrolment commitment. A signed proposal commits to a claimed association without making an ordinary enrolment, an installed profile or a valid signature proof of that association on its own.

## Canonical proposal

The [closed proposal schema](https://github.com/m7kni/brewmdm-protocol/blob/main/schema/device-enrollment-reader-pair-proposal.v1.schema.json) defines one flat JSON object. Every member below is required and is a string. The table gives the exact wire order.

| Member | Value |
| :--- | :--- |
| `authenticationGeneration` | MDM Authenticate generation UUID |
| `claimId` | Claim UUID |
| `deviceId` | Reserved agent device UUID |
| `enrolmentId` | MDM device enrolment UUID |
| `homebrewPrefix` | Literal `/opt/homebrew` |
| `instanceId` | Instance UUID |
| `keyId` | Reserved agent key UUID |
| `platform` | Literal `macos` |
| `schemaId` | Literal `urn:brewmdm:protocol:device-enrollment-reader-pair-proposal:v1` |

UUIDs use the full lower-case hyphenated ASCII hexadecimal form. The all-zero UUID is invalid; there is no extra UUID version or variant check. The six UUIDs are the only encoder inputs. The encoder supplies the three literals.

Encode as ASCII within UTF-8: double-quoted names and values, one colon between each name and value, commas between members, braces around the object, and no escapes, whitespace, byte order mark or trailing bytes. Decode with bounded strict JSON parsing, validate the shape and values, then require byte equality to the canonical encoding. Schema validation alone does not check the original bytes. Refuse invalid UTF-8, duplicate, escaped, missing or extra members, escaped values, another member order, whitespace or trailing data, null or other non-string values, wrong literals, noncanonical or zero UUIDs and exceeded limits. Never repair or normalise these inputs.

The encoder checks `ingressBytes` and the existing prefix rule with `homebrewPrefixUtf8Bytes`. The decoder reuses `ingressBytes`, `nestingDepth` and `aggregateJsonNodes` for ingress and checks the exact canonical encoding. These keys and the inherited v1 commitment widths and ranges below are defined by [the v1 commitment limits](https://github.com/m7kni/brewmdm-protocol/blob/main/schema/device-enrollment-commitment-limits.v1.json). There is no paired limits file or new numeric bound.

## Signed transcript

After validating the proposal, set `bodyDigest` to unpadded base64url of SHA-256 over the exact original UTF-8 bytes, including `schemaId`. Do not hash transport JSON, a subset of fields or a normalised substitute. Keep the closed v1 `enrollment-commitment-challenge` and `enrollment-commitment-submission` transports unchanged.

Use the existing v1 commitment framing. Prefix each payload below with its unsigned big-endian byte length of width `frameLengthBytes`. The frame count is `signedFrames`. UUID frames contain decoded bytes of width `uuidBytes`. Unsigned integer frames are big-endian of width `unsignedIntegerFrameBytes`. The challenge and digest frames contain the raw decoded bytes of widths `challengeBytes` and `digestBytes`, not their base64url text. String literals are ASCII bytes.

| Order | Frame payload |
| :--- | :--- |
| 1 | `brewmdm.device-enrollment-commitment` |
| 2 | The single protocol version byte `0x01` |
| 3 | `instanceId` UUID |
| 4 | `enrollment-commitment` |
| 5 | Decoded `challenge` |
| 6 | `challengeId` UUID |
| 7 | `deviceId` UUID |
| 8 | `keyId` UUID |
| 9 | `deviceAuthorityVersion` |
| 10 | `expectedPolicyKeyEpoch`, present and positive for paired matching |
| 11 | `macos` |
| 12 | `/opt/homebrew` |
| 13 | `POST` |
| 14 | `/agent/v1/enrollment/complete` |
| 15 | `issuedAt`, Unix seconds |
| 16 | `expiresAt`, Unix seconds |
| 17 | Decoded `bodyDigest` |

Keep the existing v1 envelope checks, including `minimumPositiveInteger` and `maximumSafeInteger` for authority and a present epoch, and the `minimumUnixSeconds` and `maximumUnixSeconds` window with `expiresAt` strictly after `issuedAt`. These are format checks, not a live validity decision. The unchanged v1 verifier checks P-256 ECDSA with SHA-256 over the framed bytes, using an uncompressed public key and a canonical low-S IEEE P1363 signature. Keep the v1 enrolment commitment signing purpose separate from the earlier claim-possession proof. There is no new signing purpose, key, signature, frame or route.

## Held context and refusal

Call the paired matcher only in an explicitly paired context. It compares all six proposal UUIDs against values you already hold independently. The source of those values is the authenticated fresh claim and reserved device and key context, together with independently verified MDM enrolment and Authenticate generation. Do not fill in expected values from the proposal or its signed envelope. The matcher also checks a valid v1 envelope with a present policy key epoch, matching `instanceId`, `deviceId` and `keyId`, the fixed platform and prefix, and the digest of the validated bytes. `claimId`, `enrolmentId` and `authenticationGeneration` are bound through the proposal digest, not extra envelope fields. Missing or unequal expected values, an invalid or mismatched envelope, or invalid proposal bytes refuse the match.

The proposal, digest and matcher check bytes and equality only. Before signing, a future caller compares the challenge digest against its own canonical proposal bytes. Completion needs separate signature verification with the reserved claim key, a live matching challenge with a held paired kind and exact digest, and independent staging and current-installation checks. Pin the exact authorised staging selection at challenge issue, including the specific authorisation use or approval receipt, device channel and authentication generation, selected profile version and content, and the assignment and apply action identities and generations. At fresh completion compare the current selection to that immutable pin under the caller's transaction fences. Missing, ambiguous, withdrawn, replaced or stale staging refuses paired completion even if the signed transcript still matches. Do not retarget an outstanding challenge or create a new association on replay. A profile proves neither key possession nor paired intent. A signature proves neither installation nor current channel eligibility. The codecs do not do this caller work or grant authority.

## Ordinary and unpaired readers

Keep the ordinary v1 platform/prefix proposal and the separate custody v2 proposal with `deviceIdentityCustody`. Both ordinary decoders refuse the paired shape; the paired decoder refuses both ordinary shapes. Do not impose the paired canonical byte rule on ordinary inputs or alter their digests, framing, epoch handling or verification. In particular, the ordinary v1 envelope's empty epoch frame is unchanged and does not match the paired context.

A reader without an independently verified paired binding stays on the ordinary policy path and does not advertise paired reader support. Do not backfill a binding or infer it from a profile, timing, correlation, the route, an unsigned flag, a v1 envelope or successful signature verification. The signature is not self-describing: the proposal and the independently held kind determine the context. A separately admitted ordinary attempt stays ordinary. Once an attempt is paired, missing context or paired refusal cannot turn it into ordinary completion. Do not try a union decoder or fall back to another revision.

## Conformance and revision boundary

The source corpus is `vectors/valid/device-enrollment-reader-pair-proposal-v1.json` (canonical bytes, held UUIDs, ordinary and custody controls, digests and refusals) and `vectors/valid/device-enrollment-reader-pair-signatures-v1.json` (fixed synthetic public key and signatures). The matching signature verifies in each of the ordinary and paired contexts; both crossed signature checks refuse. The held-context vectors compare the same signed envelope against changed expectations independently of signature verification. The `present-policy-epoch` case in `vectors/valid/device-enrollment-commitment-v1.json` is the frame oracle: keep every byte through the final length prefix and replace only the digest payload for each proposal. `vectors/device-enrollment-reader-pair-signatures-v1.provenance.json` records the exact hashes. It is not a trust root or release attestation.

The Go, Swift and TypeScript codecs implement the same passive encode, decode, digest and match boundary. This specification adds no API, package export or npm schema or vector subpath. The paired schema and fixtures remain source repository and source bundle inputs. No producer, served route, pairing writer, reader advertisement or activation is part of this batch. The control plane, macOS agent, agent core and Linux agent receive no pin or behaviour change from this document.

The new proposal tag changes the paired body's digest and hence its v1 signed transcript, not the commitment version or the ordinary transcripts. This document is itself a source bundle input, so the source archive and its manifest entry must be refreshed from the final inputs. The document does not change the npm package inputs or refresh any release output.
