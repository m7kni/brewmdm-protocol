# Managed scripts reader and bindings

This cut follows [managed script execution contexts](protocol-batch-2026-12-10-managed-script-contexts.md), which froze effective policy v6 and left reader negotiation and bindings to a later cut. It also builds on [managed tap trust reader and bindings](protocol-batch-2026-12-12-managed-tap-trust-reader.md), whose candidate v3 it extends. This cut adds the `managed-scripts-reader/v2` capability and Go bindings for effective policy v6, its managed script entries and the managed script result. No existing wire revision changes.

## Reader capability

`managed-scripts-reader/v2` is registered in tagged reader capability candidate v4, `urn:brewmdm:protocol:reader-capability-candidate:v4`. Its vocabulary is the candidate v3 vocabulary plus this one token. Schema IDs are immutable, so the token needs a new candidate identity rather than a new value in v3. Each candidate is a superset of the one before, so one candidate can carry every token a device supports. Candidate v4 keeps everything else from v3: the bounds in `device-authentication-limits.v2.json`, the set digest framing, the body digest over the exact original bytes and authentication proof v2. The legacy untagged set and tagged v2 and v3 are unchanged. All three refuse the new token, and an unknown tag never falls back to another candidate.

A device advertises the token only when it decodes and enforces the complete effective-policy v6 contract: the signed execution context of every administrator entry, the per-purpose bounds and the result record. The control plane selects v6 only for a session whose authenticated reader capability set contains the token, including when the policy carries no scripts. Without it, keep the earlier revision. `managed-scripts-reader/v1`, which effective policy v5 names, stays unregistered: no producer emits v5 and no reader advertises it.

## Go bindings

`go/protocol` gains hand-written codecs and constants generated from `managed-script-limits.v1.json`, the managed script v1 and v2 schemas, the result schema, the effective-policy v6 schema and the custom attributes schema. Every numeric bound comes from the limits file.

- Effective policy v6: the bundle and payload models, a strict transport decoder that requires `managed-scripts-reader/v2` among the authenticated capabilities, the canonical payload, the signature preimage with the version 6 frame and signature verification. The inherited terms reuse the v4 validators and the v4 canonical form.
- Managed script entries: the v2 entry model and a list validator. A list must be non-empty, in ascending bytewise script ID order without repeats and within the per-purpose counts. An administrator entry carries `coordinator-root` or `signed-in-user`; an attribute entry carries `daemon-non-root` and its attribute definition. Body, timeout, output cap and recurring interval are checked against the purpose's bounds, with body length in UTF-8 bytes.
- Managed script result: a strict decoder and encoder. The decoder applies the purpose's ingress budget to the original bytes and refuses unknown members, outcome members that do not belong to the outcome kind, streams on a refusal or unavailable output, stream text over the purpose's UTF-8 byte cap and an attribute that does not follow a complete zero-exit attribute run. An attribute value is kept as its original JSON and must match its value type, within the attribute string byte limit and the safe integer range.
- Result binding: a result is evidence only for the issued policy that matches its instance, device and effective revision, and only for an issued entry with the same script ID, script revision and purpose. Each stream must fit that entry's signed output cap, and an attribute value must name that entry's definition and value type.

`vectors/valid/effective-policy-v6.json` is a v6 policy signed by a fixture key, built from the v5 vector and the execution context entries. The Go tests and the schema conformance tests both read it, so the Go canonical form and preimage are checked against the JavaScript oracle on the same bytes.

## Not in this cut

There are no Swift or TypeScript codecs for effective policy v6 or the result record. The capability token is registered in all three languages. The protocol defines no route for the result; admitting, replaying and storing results belong to the control plane.

## Consumers

The source archive, checksum and TypeScript package change. The control plane and macOS agent repin. The macOS agent advertises the token in a candidate v4 only when its v6 reader is complete. The control plane dispatches candidate v4, gates v6 delivery on the token and can replace its own v6 payload and frame code with these bindings. Agent core and Linux advertise nothing new.
