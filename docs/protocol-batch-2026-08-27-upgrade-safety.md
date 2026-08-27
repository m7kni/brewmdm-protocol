# Protocol batch 2026-08-27: upgrade safety

This batch contains exactly BMP-0020. It adds signed effective-policy upgrade-safety intent and a
sequence-chained endpoint status/receipt contract. It does not add operation authority, mutation
results, process termination, a privilege path, version ceilings, tap trust, managed access,
enrolment, or adoption provenance.

The reviewed design is
`brewmdm-control-plane/docs/design/upgrade-safety-policy-and-deferral-contract.md`, frozen for the
cut at SHA-256 `db350715a9abb2d0b79d249bac310d8f576c39e3e717c32fd7a27fa3fef53563`.
That design owns the deadline anchor, state-dependent field rules, replay semantics, digest
preimages, authority binding, privacy boundary, and future-MDM attachment. Schema and generated
code below encode that packet without changing its text.

## Effective-policy delta

`effective-policy.v2` gains optional closed `upgradeSafety`. When present it requires
`quietHours` and `packages`; an empty package array is authoritative. Quiet hours contain a minute
of day start/end and an IANA time-zone identifier. Each canonically sorted, duplicate-free package
entry requires `{package, targetVersion, upgradeRequirementId, deadlineAt, blockingBehavior,
blockingProcesses}`. `deadlineAt` is either null or an absolute Unix second. Blocking behavior is
`defer`, `notify-then-proceed`, or `proceed`; blocker records are canonically sorted, unique
`{kind: bundle-identifier, value}` records. `defer` requires at least one blocker.

The effective-policy limits added by this batch are:

- `upgradeSafetyPackageEntries=1024`
- `upgradeSafetyTargetVersionUtf8Bytes=8192`
- `upgradeSafetyMinuteOfDayMaximum=1439`
- `blockingProcessIdentifiersPerPackage=32`
- `blockingProcessIdentifierUtf8Bytes=255`
- `notifyThenProceedGraceSeconds=900`
- `maximumUpgradeDeadlineHorizonSeconds=2592000`

## Status and receipt records

`upgrade-safety-deferral.v1` is a closed union of `upgradeSafetyStatus` and
`upgradeSafetyReceipt`. Every status member is required. Only `previousStatusDigest`,
`deadlineAt`, `observedBlockingProcesses`, `observedBlockingProcessCount`, `nextEvaluationAt`,
`notificationGraceStartedAt`, and `operationStartReceiptAcceptedAt` may be null, and their exact
state-dependent combinations are enforced by the schema and strict decoders.

The exact 12 states are `evaluating`, `deferred-blocking-process`, `deferred-quiet-hours`,
`notification-grace`, `ready`, `detection-unavailable`,
`deadline-blocked-detection-unavailable`, `deadline-forced`, `started`,
`superseded-policy-changed`, `cancelled-requirement-removed`, and
`superseded-operation-invalidated`. `started` is only an observation of an already-accepted
ordinary start receipt. There are no upgrade-safety `applied` or `failed` states; ordinary
operation result receipts remain authoritative.

Status chains start at sequence zero in `evaluating`, advance by exactly one, bind the previous
accepted status digest, and never wrap. Transition tables are generated in Go, Swift, and
TypeScript. The three non-mutation closures and `started` are terminal. Every pre-start state may
close for requirement removal, semantic policy change, or invalidated ordinary-offer authority.

`statusDigest` and `receiptDigest` are unpadded base64url SHA-256 of RFC 8785 canonical UTF-8 JSON
with the record's own digest member omitted. Null members remain present, array order is retained,
duplicate object members are refused before canonicalization, and strings are not normalized.
Common vectors freeze the exact preimage bytes and digests.

The authenticated ingestion coordinate is `(instanceId, deviceId, deferralId, sequence)`. Exact
replays inside the bounded window return the stored receipt; mismatched retained coordinates,
gaps, invalid edges, authority mismatch, or digest mismatch close with conflict and no mutation.
Compacted or expired exact-replay coordinates return gone and cannot reopen a chain.

The upgrade-safety limits are:

- `formatVersion=1`, `protocolVersion=1`
- `statusIngressBytes=65536`, `receiptIngressBytes=4096`
- `nestingDepth=8`, `aggregateJsonNodes=4096`
- `maximumSafeInteger=9007199254740991`, `maximumUnixSeconds=253402300799`
- `uuidTextBytes=36`, `digestBytes=32`, `digestBase64urlCharacters=43`
- `upgradeSafetyStates=12`, the exact enum cardinality
- `maximumStatusSequence=9007199254740991`, `maximumDeferralCount=65535`
- `statusReplayEntriesPerDeferral=256`, `statusHistoryEntriesPerDevice=256`
- `terminalReplayRetentionSeconds=86400`

## Consumer boundary

The control plane must still implement deadline anchoring, signed-policy production, ordinary-offer
and start-receipt binding, durable replay/checkpoints, and owner readback. The macOS agent must still
implement detection, persistence, notifications, closures, and the final ordinary-operation recheck.
This cut and repin prove compilation only; neither consumer reads the new contract yet. Agent-core
source does not read the seam, but its immutable package coordinate must carry the same direct
protocol revision before a product may select that revision. A future MDM consumer may deliver the
same signed entry and read status only; it cannot bypass endpoint detection, ordinary-operation
authority, or containment.

The existing `brewmdm.effective-policy/v2` revision therefore continues to emit no `upgradeSafety`
member after this cut. Schema permission and generated optional fields are not producer authority.
BMC-0095 may begin emitting the member only after its production implementation proves that every
target endpoint selected for the policy advertises or otherwise carries a reader pinned to this
protocol revision. A mixed or unknown reader set must keep the member absent; it must not rely on an
older strict v2 reader ignoring an unknown key. If BMC-0095 cannot prove that upgraded-reader gate,
its implementation must introduce a new schema revision and explicit reader selection before any
emission. Wave 71 adds neither producer logic nor a policy containing this member.
