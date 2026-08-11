# Protocol batch: v1 command result

Frozen 2026-08-11. Consumers: `brewmdm/control-plane` and `brewmdm/macos-agent`, pinned in lockstep to the single revision produced by this batch.

This document freezes the result seam for an allowlisted read-only command. It adds a distinct result family because a read-only command produces command output and a process exit status, but never enters containment and never changes package state. Fabricating mutation evidence or weakening the existing mutation-result contract would make the wire record untruthful. No backwards compatibility is owed before v1.

## 0. Batch rules

1. Both records are closed and reject unknown members. Their strict Go, Swift, and TypeScript decoders reject duplicate members, invalid nested manifests, out-of-range integers, and any member not named below.
2. All digests reuse the existing 32-byte canonical base64url digest definition. UUIDs, timestamps, ingress size, nesting depth, aggregate JSON nodes, and protocol version reuse the existing command limits and operation schema definitions.
3. `outputManifest` reuses `$defs.outputManifest` unchanged. `targetState` reuses the closed `succeeded | failed` vocabulary unchanged.
4. The only new numeric bound is `exitStatusMaximum` in `schema/command-limits.v1.json`. No generated or hand-written binding owns a second copy of that bound.
5. Command failures continue to use `operationFailureRequest` and `operationFailureReceipt` unchanged.

## 1. Command result

`$defs.commandResult`, schema ID `urn:brewmdm:protocol:command-result:v1`, is a closed record with these required fields:

- `schemaId`: the command-result schema ID;
- `protocolVersion`: `1`;
- `operationId`: the operation UUID;
- `deliveryAttemptId`: the delivery-attempt UUID;
- `offerDigest`: the accepted command-offer digest;
- `journalDigest`: the endpoint journal digest;
- `exitStatus`: the allowlisted command process's non-negative exit status;
- `outputManifest`: the existing `$defs.outputManifest` record, unchanged;
- `completedAt`: the completion timestamp in epoch seconds.

`exitStatus` is bounded from 0 through 255 inclusive. The upper bound reflects the unsigned 8-bit process exit-status domain exposed to a parent process; it is frozen as `exitStatusMaximum` in `schema/command-limits.v1.json` and enforced from that source by the schema and all three strict decoders.

A non-zero `exitStatus` does not by itself mean the operation failed. In particular, a diagnostic command can intentionally return a non-zero status while still producing the requested report. `exitStatus` records what the process returned; `commandResultReceipt.targetState` records the operation verdict. Consumers must keep those facts separate.

## 2. Command result receipt

`$defs.commandResultReceipt`, schema ID `urn:brewmdm:protocol:command-result-receipt:v1`, is a closed record with these required fields:

- `schemaId`: the command-result-receipt schema ID;
- `protocolVersion`: `1`;
- `operationId`: the operation UUID;
- `deliveryAttemptId`: the delivery-attempt UUID;
- `offerDigest`: the accepted command-offer digest;
- `outputManifestDigest`: the digest of the accepted output manifest;
- `targetState`: the operation verdict, reusing `succeeded | failed`;
- `acceptedAt`: the receipt timestamp in epoch seconds.

The receipt deliberately repeats no process exit status. It acknowledges the accepted result evidence and gives the control plane's operation verdict without collapsing that verdict into the command's exit status.

## 3. Evidence deliberately absent

Neither record carries `containmentReportDigest`, and neither carries `postStateDigest`. A read-only command changes no state, so there is no post-state to attest and no containment report to digest. Unknown-member rejection in the schema and all three strict decoders specifically proves that a `commandResult` carrying `containmentReportDigest` is refused.

This separation preserves the existing mutation evidence contract. `operationResult.containmentReportDigest` remains required and non-null, and `operationResult.postStateDigest` retains its existing semantics.

## 4. Hash revision and generation consequences

The operation schema gains two schema IDs without changing the operation domain or protocol version:

- `urn:brewmdm:protocol:command-result:v1`;
- `urn:brewmdm:protocol:command-result-receipt:v1`.

The operation binding source fingerprint changes because both `schema/operation.v1.schema.json` and `schema/command-limits.v1.json` change. Deterministic TypeScript, Swift, and Go bindings therefore gain the two schema IDs, the `exitStatusMaximum` limit, and the corresponding record models. Hand-written strict decoders and shared valid/invalid conformance vectors gain matching support.

Because the protocol repository is immutable per revision and both consumers pin it by commit SHA, this batch produces one new full protocol revision. The control plane and macOS agent must both repin to that exact revision before the shared-contract change is complete. The release archive covers `docs/`, schemas, bindings, tests, and vectors, so `pnpm release:prepare` must refresh the v1.0.0 archive and `release/v1.0.0/SHA256SUMS`.

## 5. Deliberately not in this batch

1. **`operationResult` and `operationResultReceipt` changes.** Both records and their containment and post-state evidence semantics are unchanged.
2. **Command or failure vocabulary changes.** The command subcommand list, mutating classification, flags, targets, `operationFailureRequest`, `operationFailureReceipt`, failure stages, and failure reasons are unchanged.
3. **Output-manifest changes.** `$defs.outputManifest`, output chunks, output summaries, output bounds, capture dispositions, redaction, truncation, and digest semantics are unchanged.
4. **Execution, transport, persistence, policy, or presentation.** Command authoring, delivery, non-root execution, process deadlines, output capture, ingestion, audit, storage, verdict selection, and console rendering belong to the consumers.
5. **Mutation authority or containment evidence.** These records grant no authority, attest no containment, and describe no package state transition.
