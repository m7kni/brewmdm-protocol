# Expiring script entries in ordinary device policy

These passive codecs validate policy data. They do not advertise a reader or grant execution. It replaces the proposal in [Service-account script authority](protocol-batch-2026-12-15-service-account-scripts.md). Existing readers must continue to refuse it.

## One signed head

Use `reader-capability-candidate:v9` with its exact ordered set, authenticated on the current device session, even for withdrawal. Use `effective-policy:v11`, protocol version and signature version byte 11, payload `brewmdm.effective-policy/v11`. Preserve ordinary v9 terms including local write denial. Require one active-epoch signature. Refuse a selection requiring private tap trust or evaluated group projection. Do not strip terms, union reader sets or fall back to older script contexts.

Sign the existing effective-policy frame with the new version, pinned instance and enrolled device UUIDs, baseline and effective revisions, signing epoch, issue time, SHA-256 and length of the complete canonical payload. No separate body digest, grant, confirmation or result revision. Re-enrolment must replace the device UUID. Otherwise this design cannot be used. The session cannot supply its own trust anchors.

## Entries and evidence

Omit `managedScripts` to withdraw all entries. Otherwise use strictly increasing unique `scriptId` values in byte order. Each `managed-script:v3` entry carries the final UTF-8 body without a leading BOM, NUL, substitution or normalisation. Reject malformed Unicode before conversion. Compare exact bytes. Use nonzero UUIDs. `sourceId` and the actual `scriptRevision` identify immutable content within the instance, including purpose, interpreter, non-root context, limits and attribute binding. Never reuse a source for another purpose. A type change needs a new revision. Do not convert old administrator revisions.

For `assignment`, `scriptId` equals `sourceId`. For `run-now` and `retry`, use a distinct stable per-device request UUID as `scriptId`, never a synthetic revision. These are once-only administrator requests. Attribute assignments recur. The signed schedule and exclusive `expiresAt` are part of each delivery. Use Unix seconds. Expiry must follow `issuedAt` and stay within `managed-script-authority-limits.v1.json` and any earlier request deadline. Never extend an expired request. Use `managed-script-limits.v1.json` for purpose-specific bounds and `effective-policy-limits.v1.json` for the envelope. Concurrency is per device.

Record issuance and the signed head together. Match authenticated result v1 by instance, device, effective revision, script ID, revision and purpose to that issuance. Retransmit identical evidence with the same run ID. Reject conflicting receipts. Serialise publication with applying observations. Only complete successful current typed observations can advance values. Group rules, reports and profile variables may use data, never as commands, paths or executable identifiers.

## Admission is separate

Refresh online. Serialise acceptance with final admission under the existing non-root coordinator. Recheck the accepted head, target, active key and `issuedAt <= now < expiresAt` after waiting. A newer accepted omission wins. Reject rollback, equal-revision differences and uncertain state. Durably reserve before admission by instance, device, purpose, script ID and script revision. Do not evict replayable starts. Renewal, withdrawal, restart or a schedule edit cannot reopen once. Recurrence uses the persisted last start and current interval. Pass no credentials. Collection uses the service account's existing network access. The policy cannot change network access. No root helper, new privilege, entitlement, signing change or new service.

Control and macOS must use the original-byte authentication entry points, not decoded projections. Use `AuthenticateEffectivePolicyV11` in Go, `EffectivePolicyProtocolV11.authenticate` in Swift or `authenticateEffectivePolicyV11` in TypeScript. Supply the trusted active key and target, current authenticated reader set and current Unix second independently. These checks cannot establish that the head is still current or a start has not already been consumed. Agent core and Linux must remain non-advertising. No existing schema, signature purpose or authentication proof changes.
