# Protocol batch — immutable enrolment platform and Homebrew prefix, 2026-08-18

## Status and batched revision boundary

This document freezes the BMP-0009 part of the Wave 46 protocol batch before any schema edit. It is
one contract inside the same immutable revision as BMP-0007 and BMP-0011, followed by one repin per
consumer.

Add one closed endpoint-to-server proposal record,
`device-enrollment-platform-prefix-proposal:v1`, with exactly two required values:

| Member | Frozen contract |
|---|---|
| `platform` | Closed enum `macos` or `linux`. Unknown values are refused; there is no default. |
| `homebrewPrefix` | Exact canonical absolute prefix bytes selected for this device at enrolment. |

The endpoint sends exactly this strict record as the claim-consumption challenge request body,
replacing the current literal `{}` body. The control plane strictly decodes the complete record before
allocating the commitment challenge, persists the exact platform/prefix pair with the challenge, and
binds the exact received body bytes through the existing `bodyDigest`.

The existing `device-enrollment-record:v1` and its required
`deviceIdentityCustody: system-keychain-root-helper/v1` remain unchanged. They describe the current
macOS custody implementation and are not a truthful Linux proposal shape. This batch does not invent
the Linux identity-custody variant now tracked as BMP-0012 after BMA-0034; platform/prefix commitment
is separate from final device-identity custody authority. BMP-0010 remains only the device-facts
security-union cut.

Both members then appear in the `device-enrollment-commitment:v1` challenge signed envelope and in
the submission. They are framed into the existing `brewmdm.device-enrollment-commitment` signed bytes
between `expectedPolicyKeyEpoch` and `method`. The endpoint requires the challenged pair and body
digest to equal the exact proposal it sent before asking the existing helper to sign. The submission
echoes both values, and the control plane requires exact equality with the persisted proposal and
challenge before enrollment mutation. This extends the existing signing purpose; it creates no new
purpose, helper capability, IPC service or privilege path.

## Prefix syntax and live validation

The wire value is non-empty UTF-8, at most 1,024 bytes, begins with exactly one `/`, has no trailing
slash, repeated separator, NUL, control character, empty component, `.` component or `..` component.
The schema carries the structural restriction and an auxiliary character-count ceiling; JSON Schema
`maxLength` is not byte proof. Every real strict decoder separately enforces
`utf8.count <= 1,024` from `device-enrollment-commitment-limits.v1.json`, with a multibyte over-bound
vector shared across languages.

Wire syntax cannot prove filesystem topology. Before constructing the proposal record, the enrolling
endpoint must walk every absolute prefix component descriptor-relatively from an already-open root,
using no-follow-at-every-component semantics. It then walks the relative `bin` component the same way
and opens `brew` as a regular non-symlink leaf. Every directory and leaf must have the expected type,
link count and stable device/inode identity. The endpoint retains the validated prefix descriptor and
rechecks the complete component identity immediately before proposal publication and signing. A
relative value, any symlinked ancestor/root/`bin`/leaf, mount or identity substitution, or replacement
during validation is refused before the proposal is sent.

The platform/prefix policy is closed. A macOS producer may propose only the exact pair
`macos`/`/opt/homebrew`; it rejects any challenge whose platform is not its compiled local platform or
whose prefix differs from that fixed path before signing. A future Linux producer may propose a
different absolute prefix only through its separately reviewed local descriptor-based discovery
policy and likewise rejects a challenge for any other compiled platform or any bytes other than its
exact proposal. Neither platform accepts a caller-supplied pathname.

Protocol conformance tests prove relative, malformed and cross-platform pairs. Consumer adapter tests
must use real temporary directory, ancestor/root/`bin`/leaf symlink, mount/identity substitution and
validation-time replacement cases; a string fixture cannot prove no-follow behavior. Every later
privileged reopen repeats the component walk and exact committed identity comparison rather than
trusting the pathname or a prior successful check.

## Immutability and authority

The control plane persists the exact platform/prefix pair from the verified proposal and commitment
when the device identity is first enrolled. The pair has no update operation. Replayed completion is
idempotent only when device identity, proposal digest, commitment and both values are exact matches.
Any different platform or prefix for that enrolled device identity is refused before mutation.
Changing the pair requires the separately authorised destructive unenrol/new-device-identity
lifecycle.

Control-plane persistence for these immutable facts is preassigned migration **145**; migration 144
remains reserved for BMC-0044.02. Migration 145 adds the proposal pair and digest to the pending claim
and commitment state and the immutable pair to the managed endpoint plus receipt/replay equality
state. Pre-cut endpoints have no attested pair: their new columns remain null and platform-dependent
authority features fail closed until an explicit destructive re-enrolment supplies a signed pair.
The migration must not manufacture `macos`/`/opt/homebrew` defaults from historical observation.

The values are authority-grade enrolment facts. Later device-facts reports, authenticated session
traffic, environment variables, command arguments and network policy cannot replace or amend them.
The device signature proves that the existing device key signed the exact values; it does not by
itself prove that a privileged principal inspected the root. BMA-0029 must preserve that distinction
when it selects the root prepare/finalise principal.

The Wave 46 consumer implementation is macOS-only. The control plane may parse and persist a pending
Linux proposal for diagnostics, but challenge allocation and completion must refuse
`platform: linux` before managed-endpoint mutation until BMP-0012 has landed a reviewed custody value
and the claim, proposal, commitment, receipt, replay state and enrolled endpoint all prove exact
platform/custody equality. It must never carry the current macOS custody constant through a Linux
claim ancestry.

## Generated and consumer surface

The schema, signed-frame count, bounds, vectors, Go/Swift/TypeScript bindings and strict decoders move
together in this batch. `device-enrollment-platform-prefix-proposal:v1` has actual runtime strict
decoders. Consuming Go and Swift code must call those decoders on the proposal bytes; schema
validation or type compilation is not runtime evidence.

Signature vectors cover both platforms, a Linux per-user prefix, the fixed macOS prefix, an unknown
platform, relative/dot inputs, substitution after challenge, signature mutation of either field, and
post-enrolment inequality at the consumer state boundary. Real consumer tests cover symlink topology
and replacement because those properties are not encoded in a pathname string.

The protocol cut proves the closed proposal and signed representation. Consumer repins prove
compilation only until the macOS proposal/descriptor adapter and immutable binding store plus the
control-plane challenge persistence/completion refusal explicitly consume these members. BMP-0009
must not be marked Done on cut, repin or signature vectors alone: its post-enrolment inequality AC is
consumer state and remains open until the real completion verifier and persistence boundary refuse a
fresh correctly signed unequal pair before mutation.
