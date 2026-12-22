# Protocol batch - presenter identity in a pre-authorised claim, 2026-12-22

A device that starts a pre-authorised enrolment claim may now say which hardware it is running on, by sending its serial number and hardware UUID with the claim. A server that already knows the device can compare the two values with its own record before it reserves anything.

## Contract

`preauthorized-claim-initiation` in [device enrolment v2](../schema/device-enrollment.v2.schema.json) gains two optional string members:

| Member | Value |
| --- | --- |
| `serialNumber` | 1 to `enrollmentPresenterSerialNumberUtf8Bytes` UTF-8 bytes, with no C0 or C1 control character and no `U+007F`. The same grammar as `proposedDeviceName`, with its own bound. |
| `hardwareUuid` | A lower-case hyphenated UUID, as everywhere else in this protocol. |

A message carries both members or neither. One without the other is refused, as are `null`, an empty string and any other additional member. The message stays closed, `protocolVersion` stays 2 and the schema `$id` does not change. A message without the members is valid exactly as before.

A sender that cannot read one of the values, or whose serial number is over the bound, sends neither. It never truncates a value or sends a placeholder.

Both values are self-reported. They are not proof of hardware identity, and nothing in this protocol makes them so. The server decides what a missing pair or a mismatch means.

## Proof projection

The `bodyDigest` in `preauthorized-claim-created` is not a digest of the request bytes. It covers a projection of the claim, which this batch states here for the first time. It is the unpadded base64url SHA-256 of these bytes, in order:

1. the ASCII domain `brewmdm.pre-authorisation-proof-projection.v1`;
2. one zero byte;
3. the canonical JSON of one object whose members are all strings, sorted by name: `authorizationUseId`, `challengeId`, `claimId`, `deviceId`, `endpointUpdateVariant`, `hardwareUuid`, `keyId`, `proposedDeviceName`, `publicKey`, `serialNumber`.

`hardwareUuid` and `serialNumber` are present when, and only when, the claim initiation carried them. Their values are the exact strings that were sent. Canonical JSON means the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) form: no insignificant whitespace, and only the quotation mark, the backslash and control characters are escaped. Do not escape a solidus, `<`, `>`, `&` or a non-ASCII character.

The domain stays at `v1` because a claim without the members keeps the digest it has always had. The device signs a proof over an envelope that holds this digest and refuses a response whose digest differs from its own. Neither side can therefore record or relay different presenter values without the proof failing.

[`preauthorised-claim-proof-projection-v1.json`](../vectors/valid/preauthorised-claim-proof-projection-v1.json) publishes the exact bytes and digest without the pair, with the pair, and with characters that need care in a hand-written JSON writer.

## Bounds

[`device-authentication-limits.v2.json`](../schema/device-authentication-limits.v2.json) is the authority for `enrollmentPresenterSerialNumberUtf8Bytes`. It equals `serialNumberUtf8Bytes` in the [device facts limits](../schema/device-facts-limits.v1.json), so any serial number that device facts can report also fits here. The schema's `maxLength` counts code points. The byte check belongs to the strict decoder.

## Consumer disposition

- **Control plane:** Repin, accept both forms, and add the pair to the projection only when it was sent. Compare `hardwareUuid` after lower-casing the stored value. Test the projection against the published vector. Deploy this everywhere before any agent sends the pair.
- **Shared agent core:** Repin and release. No behaviour change is needed. Re-run existing claim conformance.
- **macOS agent:** Repin after the servers it enrols with accept the pair. Read both values when the claim starts, send both or neither, and include them in the recomputed projection.
- **Linux agent:** No change is required. It keeps sending the message without the pair.

The order matters. A server that predates this batch refuses a message with the new members at its strict decoder, so an agent that sends them too early loses its pre-authorised enrolment.

## What does not change

Prepare, reconciliation and interactive claim messages, signed frames, response-signing trust and credential length are unchanged, and so is device enrolment v3. The schema, limits, vectors and generated Go, Swift and TypeScript bindings change the protocol commit identity and release inputs. Existing pins keep their original contract. This batch does not repin a consumer.
