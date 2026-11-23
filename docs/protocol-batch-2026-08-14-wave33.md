# Protocol batch — tap host agreement and endpoint diagnostics, 2026-08-14

## Status and revision boundary

This document freezes one indivisible protocol revision. The revision carries exactly three
contracts:

1. canonical public tap-remote host validation shared by the Go and Swift decoders;
2. endpoint log streaming over a closed OTLP Logs mapping; and
3. a signed effective-policy diagnostics-persistence directive.

Both implementation repositories repin this one revision once. The revision is not cut unless all
three contracts, their refusal vectors, all generated Go, Swift and TypeScript bindings, the release
archive, and the full protocol gate are green together.

The revision deliberately excludes script authority and any implementation of a privileged
diagnostics-persistence service. It also excludes the already-delivered diagnostics-level and
endpoint-update-failure work that older planning notes named. No existing unsigned diagnostics
document acquires authority in this batch.

## 1. Canonical public tap remotes

`vectors/tap-public-remotes-v1.json` is the single verdict corpus. The Go and Swift protocol tests
must both consume it directly. A copied fixture in either implementation repository is no longer
contract evidence.

A canonical public tap remote has all of these properties:

- the original value is ASCII and begins with the exact lowercase `https://` scheme;
- validation examines the raw authority bytes between the scheme and the first `/`, before any URL
  library decodes an IDNA A-label;
- the authority has no user information, password, port, IPv4 or IPv6 literal, trailing dot,
  single-label host, `localhost` host, or `.local` suffix;
- host labels are split while preserving empty subsequences, every label is non-empty and matches
  the existing lowercase ASCII DNS-label grammar, and there are at least two labels;
- an ASCII punycode label is valid when it otherwise matches that grammar; it is never decoded to
  Unicode before the verdict;
- the path is absolute and non-empty, has no empty, dot or dot-dot segment, trailing slash,
  backslash, percent escape, query or fragment; and
- reconstructing or parsing the remaining URL must not change the original bytes.

The corpus records a stable identifier, the complete remote string, the expected verdict, and a
short contract reason. In particular, the punycode remote is accepted and the empty-label remote is
rejected. The TypeScript decoder is revalidated against the same verdicts even though the security
divergence that opened this batch is between Go and Swift.

## 2. Endpoint log streaming v1

### 2.1 Configuration

`endpoint-log-stream-configuration.v1.schema.json` defines the already-resolved configuration for
one authenticated device. Its closed fields are `schemaId`, `protocolVersion`, `state`, `issuedAt`,
`expiresAt`, and `retentionClass`. `state` is `disabled` or `enabled`; `retentionClass` is
`diagnostic` or `audit`. It contains no selector, destination, tenant identity, device identity or
arbitrary attribute. The server resolves targeting before delivery. The endpoint treats expiry as
absolute local authority and never extends it after a failed refresh.

This configuration is authenticated transport state, not privileged policy authority. It controls
collection and upload only. It cannot raise a diagnostics level or authorize system-log
persistence.

### 2.2 Closed OTLP Logs mapping

`endpoint-log-batch.v1.schema.json` defines these records:

- `endpointLogRecord`: `timeUnixNano`, `severityNumber`, `severityText`, and `attributes`;
- `endpointLogLossInterval`: `firstSequence`, `lastSequence`, `severity`, and `reason`;
- `endpointLogBatchEnvelope`: `schemaId`, `protocolVersion`, `batchId`, `firstSequence`,
  `lastSequence`, `recordCount`, `resourceLogs`, `lossIntervals`, `lossLedgerSha256`,
  `uncompressedPayloadSha256`, and `signature`;
- `endpointLogBatchReceipt`: `schemaId`, `protocolVersion`, `batchId`, `firstSequence`,
  `lastSequence`, `receivedAt`, `streamReceiptId`, and `disposition`; and
- `endpointLogDeliveryHealth`: `state` and `lastAcknowledgedSequence`.

`resourceLogs` is the OTLP JSON mapping and is closed to one `ResourceLogs`, one `ScopeLogs`, and the
batch's ordered records. The resource has exactly these fixed keys: `service.name`,
`service.namespace`, `telemetry.sdk.name`, and `telemetry.sdk.language`. `service.namespace` is the
compiled product-identifier prefix. No resource or record carries tenant, device, serial, hostname,
user, installation, package, process, OS, agent or protocol identity.

The log body is absent. Each record has exactly one `brewmdm.component` and one `brewmdm.event`
attribute, with optional `brewmdm.stage`, `brewmdm.cause`, and `brewmdm.disposition`. Values come
only from the closed endpoint-log vocabularies. Unknown, duplicate, missing-required, wrongly typed
or out-of-vocabulary attributes are invalid. Severity number and text must be the fixed pair derived
from the event's existing severity; a caller cannot choose them independently.

The initial stream producers are the daemon and containment process. `root-helper` remains a valid
component value so the vocabulary stays total, but this revision adds no root-to-daemon forwarding
seam and does not make the root helper a stream producer.

### 2.3 Sequence, loss and retry contract

Records receive a monotonic local sequence. A batch is one immutable contiguous sequence interval
and is committed or refused as a whole. Loss intervals are structured batch metadata, never
synthetic log records. Their closed reasons are `buffer-pressure`, `record-invalid`,
`record-oversize`, `batch-oversize`, `authorization-expired`, `batch-expired`,
`signing-unavailable`, and `server-refused`; severity is `debug`, `info`, or `error`.

The batch identifier is the idempotency key. Ambiguous failure and retryable HTTP outcomes retain
and resend the exact same signed payload and identifier. Authentication renewal may replace only
the in-memory session. Malformed or mismatched receipts, signature rejection, invalid mapping,
unauthorized device state and quota refusal are terminal for that batch. An accepted or replayed
receipt must bind the complete batch identifier and sequence interval; partial acceptance is
invalid.

`endpoint-log-stream-limits.v1.json` is the only numeric source for configuration lifetime, ingress
bytes and structural depth, outbox bytes and records, batch bytes and records, batch age, retry
delays, loss-ledger entries, diagnostic and audit retention, bounded query windows, and per-tenant
storage quota. No schema, decoder, vector explanation or implementation source duplicates those
numbers. All three generated bindings expose the same named values; the protocol publishes only types and limits for this contract, and the receiving implementation applies them in its own strict decoder (the control plane for batches, the macOS agent for configuration).

### 2.4 Signature and custody

The batch adds the closed signing purpose `endpoint-log-batch-v1`. The signed input is the framed,
domain-separated sequence of schema identity, batch identifier, first and last sequence, record
count, loss-ledger SHA-256 and SHA-256 of the exact uncompressed OTLP payload. Its domain is
`brewmdm endpoint-log-batch v1`. Compression bytes are transport-only and are not signed.

The endpoint claims no tenant or device identity in the payload. The control plane binds both from
the authenticated device session, verifies the existing device-identity P-256 signature, recomputes
the digests, validates the closed OTLP mapping and commits the payload and receipt atomically.

Valid and invalid vectors cover configuration enable/disable and expiry, the exact resource and log
allowlists, unknown and dynamic attributes, missing required attributes, duplicate attributes,
body refusal, loss intervals, duplicate delivery, partial and mismatched receipts, signature
failure, and terminal refusal. Invalid vectors must be observed failing; parsing only the valid
fixtures is not conformance.

## 3. Signed diagnostics-persistence directive v1

`diagnostics-persistence-directive.v1.schema.json` defines a standalone signed effective-policy
directive. It has exactly `schemaId`, `protocolVersion`, `instanceId`, `deviceId`, `baselineRevision`,
`effectiveRevision`, `signingKeyEpoch`, `issuedAt`, `expiresAt`, `levels`,
`canonicalDirectiveSha256`, `canonicalDirectiveLength`, and `signatures`.

`levels` always contains `daemon`, `containment`, and `rootHelper`; each value is exactly `error`,
`info`, or `debug`. The directive has no command, executable, path, subsystem, category, service
label, selector, destination, free text or arbitrary argument. Identifiers used by a later service
remain build-variant-derived implementation details and are not carried on the wire.

The canonical signed directive consists of `expiresAt` and `levels`. Its signatures use the same
trusted effective-policy root and immutable instance, endpoint, baseline revision, effective
revision and key epoch binding as effective policy v2, under the separate domain
`brewmdm.diagnostics-persistence-directive`. The expiry is absolute. The root owner independently
validates the signature and endpoint binding; invalid, unavailable, stale, expired, revoked,
replayed or endpoint-mismatched authority is equivalent to no directive.

`diagnostics-persistence-directive-limits.v1.json` is the only numeric source for ingress bytes,
structural depth, canonical bytes, signature count and maximum directive lifetime. Generated Go,
Swift and TypeScript bindings expose and enforce those named values.

The valid vectors fix canonical bytes, digest, signature frames, signed bytes and a genuine test
signature. The semantic refusal vectors include stale effective revision, expired authority,
revoked signing epoch, replay after a later accepted revision, and endpoint mismatch. Each refusal
is exercised by stateful conformance code rather than being mislabeled as JSON-schema invalidity.

The existing `agent-diagnostics-configuration:v1` schema remains unchanged and explicitly unsigned.
It remains unusable as input to any privileged path. This revision authorizes no root service and no
host mutation; it cuts only the authority document a later approved implementation must consume.

## 4. Generation, consumers and revision consequences

After all three source contracts are complete, the root integration pass regenerates the Go, Swift
and TypeScript bindings exactly once, updates package exports and release-archive membership, and
prepares the release checksum manifest. Generated files are never edited by a lane.

The control plane and macOS agent then pin the exact new commit. The Go control-plane validator and
Swift protocol decoder reading `vectors/tap-public-remotes-v1.json` prove the host contract is read.
For endpoint log streaming and the diagnostics-persistence directive, this wave proves generated
consumer compilation only; no implementation repository reads those new documents yet.

The revision is incomplete if either consumer retains the previous protocol SHA, if any hidden pin
is stale, if a vector refusal is not observed, or if the protocol release archive does not describe
the exact committed tree.
