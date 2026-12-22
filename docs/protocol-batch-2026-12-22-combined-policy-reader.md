# Protocol batch - one reader for scripts, tap trust and group locks, 2026-12-22

A device could negotiate a reader for expiring scripts, for managed tap trust or for evaluated group locks, but never for more than one of them. An operator who used two of the features on one device had no policy that carried both. This batch adds one reader and one policy version that carry all three.

These codecs validate policy data. They do not advertise a reader, grant execution or change a trust store.

## Reader set

Use [`reader-capability-candidate:v10`](../schema/reader-capability-candidate.v10.schema.json) with this exact set, in this order:

1. `local-homebrew-writes-reader/v1`
2. `managed-scripts-reader/v3`
3. `managed-tap-trust-reader/v3`
4. `upgrade-safety-reader/v1`
5. `version-ceilings-enforcement/v1`
6. `version-locking-projection-reader/v1`
7. `version-locking-visibility/v1`

A shorter, longer or reordered set is refused, even for a policy that withdraws everything. `managed-tap-trust-reader/v3` means tap trust carried by policy v12. It exists only in this set. The set-digest domain and framing do not change.

The candidate names what a client can read. It does not select a policy version by itself. A device needs a confirmed [enrolment reader selection](protocol-batch-2026-12-20-enrolment-reader-selection.md) before a server may issue v12 to it. The server must never build this set by joining the sets of older readers.

## Policy version 12

[`effective-policy:v12`](../schema/effective-policy.v12.schema.json) uses protocol version and signature version byte 12 and payload revision `brewmdm.effective-policy/v12`. Its payload has every v11 term with its v11 rules, and two more members that are always present:

| Member | Rule |
| --- | --- |
| `tapTrust` | The v8 entry list with its v8 rules: ascending identity in byte order, no repeated identity, canonical public remotes and a known source set. An empty list withdraws all managed trust. |
| `versionLockProjection` | `assigned`, `none` or `conflict`, with the v10 meanings. `versionLockAssignment` is present exactly when the value is `assigned`. `conflict` is not withdrawal. |

An assignment repeats the envelope's effective revision. Its `issuedAt` is a UTC timestamp in the same second as the envelope's `issuedAt`. Omit `managedScripts` to withdraw all scripts. `localHomebrewWrites` stays optional and its only value is `deny`.

The envelope has one signature at the active epoch. The signed frame, the payload digest and the policy identity use the existing construction with the new version byte. The nonzero instance and device identifiers of v11 apply.

A valid newer policy of any version replaces v12 as a whole. A later v11 has no trust list, so it withdraws all managed trust. A client must not carry trust forward from the older policy.

## Script expiry does not end the rest of the policy

A script entry lives for at most `lifetimeSeconds` in the [script authority limits](../schema/managed-script-authority-limits.v1.json). Tap trust and locks have no such limit. If the whole policy lapsed with its first script, an offline device would lose its trust and its locks, and a server would refuse honest evidence about them. Version 12 therefore has two authentication entry points:

| Entry point | Checks | Returns | Use it for |
| --- | --- | --- | --- |
| Current | Signature, target, reader set, `issuedAt <= now` and every script unexpired | The whole policy | Accepting a policy, and every script admission |
| Standing | Signature, target and reader set | The policy without any script entry | Tap trust, locks and other lasting terms from a policy that was already accepted, and binding reports to it |

| Language | Current | Standing |
| --- | --- | --- |
| Go | `AuthenticateEffectivePolicyV12` | `AuthenticateStandingPolicyV12` |
| Swift | `EffectivePolicyProtocolV12.authenticate` | `EffectivePolicyProtocolV12.authenticateStanding` |
| TypeScript | `authenticateEffectivePolicyV12` | `authenticateStandingPolicyV12` |

The standing result never contains a script, so it cannot be used to run one. Its missing script list says nothing about withdrawal. Never use the standing entry point to accept a policy from the network. Neither entry point proves that a policy is still the newest one. Selection, revision floors, replay state and the current enrolment stay with the caller.

## Tap trust reports

The [`tap-trust-application-report:v2`](../schema/tap-trust-application-report.v2.schema.json) wire format does not change. Its `policyIdentity` names a v12 policy in the same way as a v8 policy. The repair key keeps its domain and is derived from the v12 envelope digest, so a key from one policy never matches another.

Each language has a v12 binding check that takes the standing result: `VerifyTapTrustApplicationReportBindingV12` in Go, `TapTrustReportCodecV2.verifyBinding` in Swift and `verifyTapTrustApplicationReportBindingV12` in TypeScript. The rules are those of v8: the same target and policy identity, an observation between issue and receipt, and rows that are a subset of the signed list in signed order with the signed remote. Go also binds existing lock receipts to a v12 assignment with `VerifyVersionLockAssignmentReceiptBindingV12`.

A report is evidence from the device. It does not prove what the device trusts now.

## Vectors

- [`reader-capability-candidate-v10.json`](../vectors/reader-capability-candidate-v10.json) has the accepted set with its digests, and refusals for reordered, partial, repeated, extended and older sets.
- [`effective-policy-v12.json`](../vectors/effective-policy-v12.json) has unsigned policies with exact canonical payloads and signature frames. They cover full and empty trust, each lock state, and scripts present and absent. Its `invalid` list has payload changes that every decoder must refuse after the digest is recomputed.

The vectors contain no signature. Each test suite signs the published frame with a key that it makes and discards.

## Bounds

No numeric bound is added. The existing limits for reader sets, the policy envelope, scripts, tap trust and tap operations apply.

## Consumer disposition

- **Control plane:** Repin first. Accept candidate v10, issue v12 only to a session with that exact set and a confirmed selection, and bind reports through the standing entry point. Deploy before any agent proposes v10.
- **macOS agent:** Repin after the servers it uses accept v10. Use the current entry point for acceptance and scripts, and the standing entry point for trust, locks and reports.
- **Shared agent core:** Repin when the macOS agent does. No behaviour change is needed.
- **Linux agent:** No change is required.

## What does not change

Every earlier candidate, policy and report schema keeps its accepted values, canonical bytes and digests. Existing pins keep their contract. This batch does not repin a consumer.
