---
kind: reference
reader: integrator
---

# Protocol batch: pre-authorised claims that name their platform, and the Linux signer purposes

A device can enrol with a token instead of waiting for approval. Until now that claim could only mean a Mac. This batch adds a revision that names the platform and custody, and publishes the closed list of things the Linux signer may sign.

**This cut makes shapes decodable. It admits nothing.** A control plane keeps refusing Linux until it changes its own code and passes [the admission gates](protocol-batch-2026-11-30-linux-root-key-custody.md#3-gates).

## Pre-authorised initiation v3

[`device-enrollment-preauthorized-initiation.v3.schema.json`](../schema/device-enrollment-preauthorized-initiation.v3.schema.json) has the members of the `preauthorized-claim-initiation` message in [device enrolment v2](../schema/device-enrollment.v2.schema.json), with `protocolVersion` 3 and two more required members, `platform` and `deviceIdentityCustody`. They must form one row:

| `platform` | `deviceIdentityCustody` |
| --- | --- |
| `macos` | `system-keychain-root-helper/v1` |
| `linux` | `root-key-file-root-signer/v1` |

The optional `serialNumber` and `hardwareUuid` pair keeps its [existing rules](protocol-batch-2026-12-22-enrolment-presenter-identity.md). The Homebrew prefix is not here. As for an interactive claim, it arrives in the platform and prefix proposal. All bounds come from the [device authentication limits](../schema/device-authentication-limits.v2.json), so there are no new ones.

### No platform means macOS

A v2 claim has no platform member and always means the macOS row, exactly as before. Its bytes, its digest and its decoder do not change.

- A server never works out a missing platform from the device name, the user agent, the token or anything else.
- A v2 message with a `platform` member is refused, and so is a v3 message without one.
- A Linux device always sends v3. If the server refuses it, the device stops. It never retries as v2, because that would claim to be a Mac.

### Choosing the revision

Read `protocolVersion` from the bounded original body, with duplicate members refused, and select one decoder. Never try the other one after a refusal. Keep the revision, platform and custody with the claim. A repeated request for the same claim must carry the same three values.

### Proof digest

The `preauthorized-claim-created` response keeps its v2 shape. Its `bodyDigest` covers the [proof projection](protocol-batch-2026-12-22-enrolment-presenter-identity.md#proof-projection). For a v3 claim the projection also has `platform` and `deviceIdentityCustody`, in name order with the rest. The domain stays the same, because the two extra members already keep a v3 digest apart from every v2 digest.

The device builds the digest from what it sent and refuses a response that differs. It then signs over that digest, so neither side can record another platform without the proof failing. `PreauthorisedClaimProofDigestV3` in Go and `claimProofDigestV3` in Swift build it.

### After the claim

A v3 claim continues with proposal v2, commitment v2 and [receipt v2](protocol-batch-2026-12-23-enrolment-receipt-and-binding.md). The platform and custody in each must equal the claim's. A v2 claim continues with the v1 records. There is no path between them. The one-use prepare and reconcile messages do not change and stay macOS only.

## Linux signer purposes

[`linux-signer-purpose.v1.schema.json`](../schema/linux-signer-purpose.v1.schema.json) is now the authority for the closed set. It replaces the table in [the November 26 design](protocol-batch-2026-11-26-linux-custody-and-security-facts.md) and adds `device-enrollment-binding-v5`. Each row names the exact first frame and the limits file that holds the frame count.

| Purpose | What the signer checks after the first frame and the frame count |
| --- | --- |
| `device-authentication-v2` | The full message |
| `device-enrollment-commitment-v2` | The full message |
| `device-enrollment-binding-v5` | The full message, and that its fingerprint is the signer's own key |
| `endpoint-log-batch-v1` | The width of each frame |
| `version-lock-application-receipt-v1` | The width of each fixed frame, the bound of each text frame, the version, and that its fingerprint is the signer's own key |

The first frame of a log batch is its schema identifier. The separate `domain` text in that batch's signature object is not part of the signed bytes.

`RequireAdmissibleV1` in Go and `requireAdmissible` in Swift apply the row. The signer calls it with its own public key before every signature and gives one answer to every refusal. Any purpose not in the table is refused, including device lifecycle proofs, commitment v1 and older bindings.

The check does not show that a challenge came from a real server. A caller the signer admits can still get a signature on any well-formed message of an admitted purpose. The peer and lifetime rules of the custody batch still decide who may ask.

## Consumer disposition

- **Control plane:** decode v3 beside v2, keep the declared row with the claim, and build the v3 projection. Keep refusing Linux until the admission gates pass. Deploy before any agent sends v3.
- **Linux agent:** send v3 for a token. Check every signing request with the purpose table.
- **macOS agent:** no change is needed. It may keep sending v2.
- **TypeScript package:** no new export.

## Vectors

[`device-enrollment-preauthorized-initiation-v3.json`](../vectors/valid/device-enrollment-preauthorized-initiation-v3.json) holds valid claims with their projection and digest, the v2 claim each one differs from, and edits that must be refused. [`linux-signer-purposes-v1.json`](../vectors/valid/linux-signer-purposes-v1.json) holds valid bytes for each purpose, bytes that must be refused, and purposes that are not listed.
