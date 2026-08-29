# Protocol batch — authenticated daemon runtime-surface status, 2026-08-29

## Status and revision boundary

This document freezes the protocol half of Wave 80 and must be landed before either consumer is
repinned. It adds one minimal authenticated agent-to-control-plane record,
`runtime-surface-status:v1`, for the daemon's current runtime-surface projection. It is deliberately
separate from policy acknowledgement and from liveness, polling, inventory, socket, or process
signals. A healthy-looking session cannot substitute for this record.

The record is closed and contains exactly four required members:

| Member | Frozen contract |
|---|---|
| `schemaId` | Exactly `urn:brewmdm:protocol:runtime-surface-status:v1`. |
| `protocolVersion` | Exactly unsigned integer `1`. |
| `state` | Closed enum `startup-retrying` or `surfaces-ready`; unknown values are refused. |
| `reportedAtUnixMilliseconds` | Canonical non-negative unsigned integer timestamp, at most `253402300799000` (UTC 9999-12-31T23:59:59.000Z). |

The endpoint emits `startup-retrying` before each bounded startup recovery sleep and emits
`surfaces-ready` only after all runtime surfaces have successfully launched. The control plane
accepts the record only over an already authenticated active agent session and projects the newest
reported timestamp per endpoint. Equal timestamps with a different state conflict; older records
are ignored; exact replays are idempotent. No state is inferred from a socket pathname, a process,
`last_seen_at`, policy polling, inventory, or any other observation.

## Bounds and strict ingress

`schema/runtime-surface-status-limits.v1.json` is the sole numeric authority. It freezes:

- `formatVersion: 1` and `protocolVersion: 1`;
- `maximumDocumentBytes: 512`;
- `maximumUnixMilliseconds: 253402300799000`; and
- `maximumFutureSkewMilliseconds: 300000`.

The schema carries the closed object, required members, exact schema/version constants, closed state
enum, and timestamp integer range. Every language binding and public decoder must consume the limits
file rather than restating a bound. Raw ingress rejects invalid UTF-8, unknown or missing members,
duplicate members (including escaped-name duplicates), non-canonical unsigned integer spellings,
negative/fractional/exponent values, overflow, trailing JSON content, invalid schema/version/state,
and documents larger than `maximumDocumentBytes`. A timestamp beyond the maximum or more than the
future-skew allowance at the receiver is refused. The maximum timestamp is a protocol representable
bound; future-skew validation is a receiver-time policy and is not encoded in the schema.

The generated Go, Swift, and TypeScript surfaces expose the frozen constants and closed state. The
strict Go and Swift decoders are hand-written ingress code around those generated values. TypeScript
exports the generated shape/constants and its strict validator is intentionally not used by either
consumer in this batch. Shared valid and invalid vectors exercise all three decoder implementations.

## Consumer boundary and exclusions

Control-plane migration 170 stores one current per-endpoint projection with `state`, `reported_at`,
and `updated_at`; the authenticated route consumes this record only after session authorization.
Owner device detail exposes the projection as an explicit nullable status. The macOS agent keeps one
durable current journal record, reports it with the existing authenticated session, and retries
delivery without changing the daemon's privilege boundary.

This batch does not add a new authority, identity, credential, IPC surface, state, or recovery policy;
does not make the record signed; and does not claim that the status proves installed runtime health.
The protocol cut proves only strict cross-language contract behavior. Consumer compilation after a
repin and an installed Release A enrol-then-assign exercise are separate acceptance evidence.

## Release and hash consequences

The schema, limits, bindings, strict decoders, vectors, package exports, and release archive move
together in this immutable revision. The protocol package artifact must include the runtime-status
schema, limits, generated TypeScript entry point, valid/invalid vectors, and their public exports.
`just release-prepare` refreshes the release manifest and checksums after this document and every
released input are in place. No existing protocol record, signing frame, or hash revision changes.
