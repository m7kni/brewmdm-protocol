---
kind: reference
reader: integrator
---

# Protocol batch: enrolment completion receipt v2 and local binding v5

[The Linux custody batch](protocol-batch-2026-11-30-linux-root-key-custody.md) cut the records that carry a device's platform and custody up to the commitment. It left out two shapes: the receipt the server returns at completion, and the signed record the device keeps afterwards. This batch cuts both.

**This cut makes shapes decodable. It admits nothing.** A control plane that refuses Linux keeps refusing it until it changes its own code and passes [the admission gates](protocol-batch-2026-11-30-linux-root-key-custody.md#3-gates). No migration, default or repin gives an existing record a version or a custody value.

## Completion receipt v2

[`device-enrollment-receipt.v2.schema.json`](../schema/device-enrollment-receipt.v2.schema.json) defines two closed shapes.

- `receipt` is the stored record. It repeats the claim, the reserved device, key and session identifiers, the policy versions, the exact platform, custody and prefix row, and three times in Unix seconds.
- `completion` is the response: `credentialState`, `receipt` and, only when the state is `issued`, `session`. The session is the existing `device-session` message of device authentication v2. `not-reissued` forbids it, so a replay cannot carry a second credential.

`protocolVersion` is inside the receipt, so a stored or replayed receipt describes itself. `sessionIdleExpiresAt` and `sessionAbsoluteExpiresAt` are exactly the device session lifetimes in the [device authentication limits](../schema/device-authentication-limits.v2.json) after `enrolledAt`. The session's times equal the receipt's.

The receipt repeats the custody the device declared. It carries no custody class, because the class is the server's own finding and not something a device should act on. Neither value proves where the key lives.

### Choosing the revision

A claim completed with commitment v2 gets receipt v2. A claim completed with commitment v1 keeps the receipt it has today, which has no version. Both sides choose the decoder from the claim they hold. Never try one decoder and then the other, choose from the shape of the response, or store a v1 claim's receipt as v2.

### Client check

Decoding proves only that a receipt is well formed. Before it writes a binding or uses the credential, on a first answer and on every replay, a client compares the receipt with the claim it holds and the challenge it signed: claim, instance, device and key identifiers, device name, placement, both policy versions, and the custody row. Text is compared byte for byte, so a differently composed accent is a mismatch. `RequireReceiptMatchesClaimV2` in Go and `requireMatch` in Swift do this.

**Placement of a pre-authorised claim.** An interactive client proposed its placement, so it has a value to compare. A pre-authorised client does not: the token fixes the placement on the server, and neither the claim nor any answer before the receipt carries it. For that claim only, the client passes the receipt's own placement as the held value. No other member may be filled this way.

- The client may show the placement as what the server reports, and may rely on every other comparison as usual.
- The client may not conclude that the placement is the one the token was made with, or that anything the device signed covers it. It must not decide anything from it.
- A mismatch cannot be seen on the device. The server must take the placement from the token's own record.

## Local binding v5

The binding tells a device, after a restart, which server and enrolment it belongs to. Versions 1 to 4 are private macOS agent formats and are not defined here. Version 5 is the first one shared by both platforms and the first to name the claim and the custody.

[`device-enrollment-binding.v5.schema.json`](../schema/device-enrollment-binding.v5.schema.json) describes the values. A device stores the framed bytes and never the JSON form.

### Signed bytes

Fourteen frames, each preceded by its length as two big-endian bytes, as in the commitment:

| Frame | Value |
| --- | --- |
| 1 | ASCII `brewmdm.enrollment-binding` |
| 2 | One byte, `5` |
| 3 | Canonical HTTPS origin |
| 4 to 7 | Instance, claim, device and key identifiers, 16 bytes each |
| 8 | SHA-256 of the 65-byte uncompressed public key |
| 9 | Device authority version, 8 big-endian bytes |
| 10 | Expected policy key epoch, 8 big-endian bytes, or empty for none |
| 11 to 13 | Platform, custody and Homebrew prefix |
| 14 | Approval source: `interactive` or `preauthorized` |

The reserved device identity key signs these bytes with ECDSA P-256 over SHA-256. The stored record is the signed bytes followed by the raw 64-byte signature in low-S form. There is no length, padding or trailing data around it.

[`device-enrollment-binding-limits.v1.json`](../schema/device-enrollment-binding-limits.v1.json) is the authority for the frame count and the largest record. A client reads no more than `recordBytes` from the file.

### Writing and reading

- Write the binding only after the receipt matches the held claim. `NewBindingV5` and `makeBinding` refuse any other receipt.
- Create it once and make it durable before reporting enrolment complete. Never overwrite one, and never build one from an older version or from a server response alone.
- To open it, supply the public key read from the key custodian at that moment, and the origin, platform and custody the client already has. The reader refuses a record that is too large, laid out differently, of another version or signed by another key, and one whose fingerprint, origin, platform or custody differs.
- A record that is present and refused is a fault to report. It is not the same as no record, and must not start a new enrolment.
- A later session must name the same instance, device and key as the binding.

The binding protects against a changed file and a key that has been swapped. Someone who holds the key and can write the file can produce a valid one.

## Signer purpose

The Linux signer admits this record under the purpose `device-enrollment-binding-v5`. It parses the bytes, checks that the fingerprint is its own key's, and only then signs. The [purpose table](protocol-batch-2026-12-23-linux-token-enrolment.md#linux-signer-purposes) has the full set. The macOS root helper needs the same purpose if the macOS agent adopts v5. This adds no capability to either signer.

## Consumer disposition

- **Control plane:** return and store receipt v2 only for a claim completed with commitment v2. Replay the stored values unchanged. Keep refusing Linux until the admission gates pass.
- **Linux agent:** decode receipt v2, compare it, then write and read binding v5. It has no earlier format to support.
- **macOS agent:** no change is needed. It keeps its current receipt and binding until it adopts commitment v2, and existing bindings stay valid.
- **TypeScript package:** no new export. Neither record is read by a browser.

## Vectors

[`device-enrollment-receipt-v2.json`](../vectors/valid/device-enrollment-receipt-v2.json) holds a receipt and both responses for each platform, with edits that every decoder must refuse and valid receipts that do not match the claim. [`device-enrollment-binding-v5.json`](../vectors/valid/device-enrollment-binding-v5.json) holds the values, signed bytes, digest and signature for each platform, and records that must not open. Most of those are signed by the right key, so the layout and value checks have to refuse them.

## Out of scope

Key rotation, re-enrolment, any hardware class, and any change that lets a Linux device enrol.
