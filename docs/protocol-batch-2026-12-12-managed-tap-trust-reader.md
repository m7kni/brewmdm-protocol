# Managed tap trust reader and bindings

This cut follows [managed tap trust](protocol-batch-2026-12-10-managed-tap-trust.md). That cut froze effective policy v8, the tap trust application report and the shared vectors, and left reader negotiation and bindings to a later cut. This cut adds the reader capability and the Go, Swift and TypeScript bindings for the tap trust terms. No existing wire revision changes.

## Reader capability

`managed-tap-trust-reader/v1` is registered in tagged reader capability candidate v3, `urn:brewmdm:protocol:reader-capability-candidate:v3`. Its vocabulary is the candidate v2 vocabulary plus this one token. Schema IDs are immutable, so the token needs a new candidate identity rather than a new value in v2. Candidate v3 keeps everything else from v2: the bounds in `device-authentication-limits.v2.json`, the set digest framing, the body digest over the exact original bytes and authentication proof v2. The legacy untagged set and tagged v2 are unchanged. Both refuse the new token, and an unknown tag never falls back to another candidate.

A device advertises the token only when it decodes and enforces the complete effective-policy v8 contract. That includes every inherited term, with managed script contexts among them, treats an empty `tapTrust` list as withdrawal and produces `tap-trust-application-report:v1`. The control plane selects v8 only for a session whose authenticated reader capability set contains the token. Without it, keep the earlier revision and the unnegotiated trust refusal. This follows the existing rule that a policy revision goes only to a reader that has proved support for it, as `version-ceilings-enforcement/v1` does for v4.

Candidate v3 registers no other token. Readers of other unregistered capabilities, such as the managed script readers that the v5 and v6 documents name, need their own later candidate.

## Bindings

Each language gains generated constants and a hand-written strict codec:

- `tap-trust-limits.v1.json` supplies the only tap count ceiling. The report and v8 schemas supply the identifiers, report states and admitted `sources` arrays. The tap operation limits supply the identity and remote byte bounds, and the public remote rule is the one the tap operation readers already apply.
- The tapTrust decoder reads the original bytes of a bare `tapTrust` array under the effective-policy ingress, depth and node limits. It refuses unknown or differently cased members, null, duplicate members, trailing bytes, an unadmitted or reordered `sources` array, a non-public remote and a list that is not in ascending bytewise identity order without repeats. It does not authenticate the policy that carried the list.
- The report decoder applies the same limits and requires plain unsigned decimal integers. A verified report must carry `appliedTaps`, which may be empty. An unavailable report must not carry it. The encoder keeps an empty verified readback as an explicit empty array.
- The binding check accepts a report only for the exact issued policy: the same instance and device, a policy identity equal to the issued one, and every applied pair present with the same identity and remote in that policy's `tapTrust` list.

`vectors/managed-tap-trust-codec-v1.json` holds the shared raw and binding verdicts, built from the existing managed tap trust fixture. All three test suites read it.

## Not in this cut

There is no effective-policy v8 bundle codec in any language yet. That codec covers the envelope, the version 8 signature frame, the canonical payload and the inherited v5 and v6 terms, and it belongs to a later cut. Until a consumer verifies the signed v8 envelope, the tapTrust decoder only checks bytes taken from a policy that the consumer has already authenticated.

The protocol defines no route for the report. Admitting, replaying and storing reports belong to the control plane, as for the other device reports.

## Consumers

The source archive, checksum and TypeScript package change. The control plane and macOS agent repin. The macOS agent advertises the token in a candidate v3 only when its v8 reader is complete. The control plane dispatches candidate v3 and gates v8 delivery on the token. Agent core and Linux advertise nothing new.
