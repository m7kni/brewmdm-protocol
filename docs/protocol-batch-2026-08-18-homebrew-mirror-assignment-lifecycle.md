# Protocol batch — Homebrew mirror assignment lifecycle, 2026-08-18

## Status and revision boundary

This document freezes Cut 3 for BMC-0009.01. The cut adds exactly three standalone protocol records:

- `homebrew-mirror-assignment:v1`, the immutable assignment delivered to one authenticated endpoint;
- `homebrew-mirror-assignment-receipt:v1`, proof that the endpoint durably retained that exact
  assignment; and
- `homebrew-mirror-effective-report:v1`, proof that the endpoint selected that exact assignment as
  its current mirror configuration, or durably cleared that selection, for managed formula
  operations.

The records bind assignment identity, assignment revision and materialisation-plan identity to the
existing Cut 1 `homebrew-mirror-configuration:v1` record. They replace the Wave 41 design's bodyless
`If-Match` acknowledgement and header-only revision framing. A delayed or replayed report now carries
the complete immutable identity tuple in its protocol body and cannot be mistaken for a later
assignment that happens to contain the same mirror coordinates.

This document is the design freeze, not the protocol cut. No payload may claim one of the three new
schema IDs until the schemas, limits, generated Go, Swift and TypeScript bindings, strict decoders,
digest helpers, conformance vectors, release archive and full protocol gate land in one immutable
revision. The control plane and macOS agent then repin that exact revision in lockstep.

## 1. Frozen identity model

Every assignment is identified by this closed tuple:

| Member | Frozen meaning |
|---|---|
| `instanceId` | Lowercase UUID of the already trusted control-plane instance. It is copied from the endpoint's enrollment authority and is not allocated by this domain. |
| `assignmentId` | Lowercase UUID allocated once for the immutable assignment. It is never reused. |
| `assignmentRevision` | Non-zero globally monotonic safe integer allocated at activation. A rollback is a fresh, higher revision rather than reuse of an earlier revision. |
| `materialisationPlanId` | Lowercase UUID of the immutable customer-materialisation plan whose readiness authorised the assignment. It is never reused for different plan bytes. |
| `materialisationPlanDigest` | SHA-256 of the control plane's exact immutable plan bytes, encoded as 43-character unpadded base64url. |
| `assignmentDigest` | SHA-256 of the exact assignment response body bytes, encoded as 43-character unpadded base64url. It appears in reports, not in the assignment body whose bytes it hashes. |

`materialisationPlanId` names the plan object and `materialisationPlanDigest` fixes its content. The
digest is over the exact serialized plan bytes persisted at plan creation, not over a later database
projection or reconstructed encoding. The endpoint does not fetch or interpret the plan and does not
treat its digest as a signature. It retains and echoes both values so its evidence cannot be
reattributed to another plan. The control plane rejects any attempt to associate a plan ID with a
second byte sequence or digest.

`assignmentDigest` is deliberately a digest of received bytes rather than a re-encoding. The control
plane persists one exact assignment body per assignment and serves those same bytes on every retry.
The endpoint hashes the bytes before decoding, validates the decoded record, then durably retains the
same bytes and digest. Neither consumer may parse and re-serialise the record to calculate this digest.
This avoids a cross-language JSON-canonicalisation dependency while cryptographically binding the
nested Cut 1 configuration and every identity member.

All digests are integrity identities, not authority signatures. Delivery and reporting use the
existing mutually authenticated endpoint session and endpoint-scoped authorisation. This cut neither
changes effective-policy signing nor creates a new signing purpose.

`instanceId` binds the otherwise unsigned assignment lifecycle to the authority the endpoint already
trusts through enrollment. The endpoint rejects an assignment whose `instanceId` differs from its
durably pinned enrollment binding. Session renewal within one instance does not change this identity.
An authorised enrollment or trust transition to a different instance installs a distinct authority
binding before that instance can start a new assignment history.

## 2. Assignment record

`schema/homebrew-mirror-assignment.v1.schema.json` defines a closed object with exactly these required
members:

| Member | Frozen value or meaning |
|---|---|
| `schemaId` | Exact constant `urn:brewmdm:protocol:homebrew-mirror-assignment:v1` |
| `protocolVersion` | Exact constant `1` |
| `instanceId` | Lowercase UUID of the trusted control-plane instance |
| `assignmentId` | Lowercase UUID from the frozen identity tuple |
| `assignmentRevision` | Non-zero globally monotonic safe integer |
| `materialisationPlanId` | Lowercase UUID from the frozen identity tuple |
| `materialisationPlanDigest` | 32-byte SHA-256 encoded as unpadded base64url |
| `configuration` | One complete valid `homebrew-mirror-configuration:v1` record, unchanged from Cut 1 |

There are no optional or nullable members. Unknown or duplicate members invalidate the record,
including duplicate members inside `configuration`. The nested configuration is not widened,
re-versioned or copied into a second generated type.

An illustrative conforming record is:

```json
{
  "schemaId": "urn:brewmdm:protocol:homebrew-mirror-assignment:v1",
  "protocolVersion": 1,
  "instanceId": "00112233-4455-6677-8899-aabbccddeeff",
  "assignmentId": "018f3f66-2bd9-7b70-8000-000000000101",
  "assignmentRevision": 42,
  "materialisationPlanId": "018f3f66-2bd9-7b70-8000-000000000201",
  "materialisationPlanDigest": "uQgbRg2H75v55-0A0c8Rj9N4FhVAYQ2EqWPyZ0lQF7M",
  "configuration": {
    "schemaId": "urn:brewmdm:protocol:homebrew-mirror-configuration:v1",
    "protocolVersion": 1,
    "apiBaseURL": "https://mirror.example.test/homebrew/api",
    "artifactBaseURL": "https://mirror.example.test/homebrew/v2",
    "packageKind": "formula",
    "artifactDomainNoFallback": true,
    "publicAPIFallback": "forbidden",
    "publicEgress": "forbidden",
    "sourceBuildFallback": "forbidden"
  }
}
```

The values are fixtures, not runtime defaults. The digest example fixes encoding and length only; its
bytes do not claim to hash the illustrative record.

### Delivery and rollback-resistance semantics

The control plane returns the exact assignment bytes only to an authenticated endpoint included in
the assignment's frozen target snapshot. The endpoint requests `Accept-Encoding: identity`. The
response is the transformation-free representation: it has no `Content-Encoding`, carries exact
`Content-Type: application/json`, carries `Cache-Control: no-store, no-transform`, and carries one
strong ETag whose opaque value is the quoted 43-character `assignmentDigest`. Weak validators,
compressed content and any other content coding are refused. The endpoint computes SHA-256 over the
HTTP message-body octets after transfer framing, before JSON decoding, and requires that digest to
equal the strong ETag. Those octets are the client-visible digest input and the bytes retained
durably. Transfer framing such as HTTP chunk boundaries is not part of the digest. The response route
and authenticated endpoint identity stay in control-plane OpenAPI; they do not become protocol
members.

The endpoint validates the entire record and its trusted `instanceId` before mutation. Under the same
exclusive durable-state lock used for replacement, it reads a highest-accepted assignment watermark
containing the complete identity tuple, digest and exact raw bytes. With no watermark, the first valid
revision may be accepted. A higher revision advances the watermark and retained assignment together
in one atomic durable replacement. An equal revision is idempotent only when every identity member,
the digest and the exact raw bytes are byte-identical; an equal-but-different or lower revision is
refused without mutation or receipt. A session renewal, process restart, failed decode, delivery retry
or local clearing of effective state never resets the watermark. Only an already authorised and
durably completed transition to a different trusted `instanceId` starts that new instance's separate
revision history.

Concurrent deliveries are serialized by that lock and re-evaluate the watermark after acquiring it.
Therefore two concurrent higher revisions can only leave the greatest successfully persisted
revision, and a delayed lower response cannot replace it. A decode, digest, persistence or
atomic-replacement failure leaves both the prior watermark and retained assignment unchanged and emits
no receipt. There is no partially retained state.

No assignment means managed restricted-egress formula operations are ineligible. A newer assignment
does not become effective merely because it was delivered or retained.

## 3. Durable-retention receipt

`schema/homebrew-mirror-assignment-receipt.v1.schema.json` defines a closed object with exactly these
required members:

| Member | Frozen value or meaning |
|---|---|
| `schemaId` | Exact constant `urn:brewmdm:protocol:homebrew-mirror-assignment-receipt:v1` |
| `protocolVersion` | Exact constant `1` |
| `receiptId` | Lowercase UUID allocated once and reused unchanged for retries of this event |
| `instanceId` | Exact value from the retained assignment and trusted enrollment binding |
| `deviceId` | Lowercase UUID of the endpoint that retained the assignment, from that binding |
| `assignmentId` | Exact value from the retained assignment |
| `assignmentRevision` | Exact value from the retained assignment |
| `materialisationPlanId` | Exact value from the retained assignment |
| `materialisationPlanDigest` | Exact value from the retained assignment |
| `assignmentDigest` | SHA-256 of the exact retained assignment bytes |
| `retainedAt` | RFC 3339 timestamp for the completed atomic retention |

There is no refusal or failure outcome in this record. It is emitted only after the assignment bytes,
digest and identity tuple are durably and atomically retained. Failure is represented by absence of a
valid receipt and by bounded local diagnostics; this cut does not create a general error-reporting
channel.

An illustrative conforming record is:

```json
{
  "schemaId": "urn:brewmdm:protocol:homebrew-mirror-assignment-receipt:v1",
  "protocolVersion": 1,
  "receiptId": "018f3f66-2bd9-7b70-8000-000000000301",
  "instanceId": "00112233-4455-6677-8899-aabbccddeeff",
  "deviceId": "10112233-4455-6778-899a-bbccddeeff00",
  "assignmentId": "018f3f66-2bd9-7b70-8000-000000000101",
  "assignmentRevision": 42,
  "materialisationPlanId": "018f3f66-2bd9-7b70-8000-000000000201",
  "materialisationPlanDigest": "uQgbRg2H75v55-0A0c8Rj9N4FhVAYQ2EqWPyZ0lQF7M",
  "assignmentDigest": "En3L4JmDTd5Y8a6ttdD0jwbhrKzls8M8e_ArG7oV5Wc",
  "retainedAt": "2026-08-18T06:30:00Z"
}
```

## 4. Effective report

`schema/homebrew-mirror-effective-report.v1.schema.json` defines a closed object with exactly these
required members:

| Member | Frozen value or meaning |
|---|---|
| `schemaId` | Exact constant `urn:brewmdm:protocol:homebrew-mirror-effective-report:v1` |
| `protocolVersion` | Exact constant `1` |
| `reportId` | Lowercase UUID allocated once and reused unchanged for retries of this event |
| `instanceId` | Exact value from the retained assignment and trusted enrollment binding |
| `deviceId` | Lowercase UUID of the endpoint making the transition, from that binding |
| `effectiveState` | Closed enum `selected` or `cleared` |
| `assignmentId` | Exact value from the assignment whose state changed |
| `assignmentRevision` | Exact value from that assignment |
| `materialisationPlanId` | Exact value from that assignment |
| `materialisationPlanDigest` | Exact value from that assignment |
| `assignmentDigest` | SHA-256 of that assignment's exact retained bytes |
| `transitionedAt` | RFC 3339 timestamp when the endpoint durably completed the transition |

`selected` means the endpoint has atomically selected the exact retained assignment as its current
mirror configuration and will apply its Cut 1 mapping to managed formula operations. `cleared` means
the endpoint has durably stopped treating that exact assignment as effective after local loss,
corruption or another fail-closed condition. Clearing does not erase the retained assignment or the
highest-accepted watermark, and it cannot make an older revision eligible. The state machine for one
assignment revision is closed and monotonic: retained may become selected, and selected may become
cleared; cleared is terminal. Selecting again requires a fresh higher assignment revision, even when
it carries byte-identical coordinates and the same plan.

The endpoint emits each report only after the corresponding atomic transition succeeds. A selected
report may arrive before its matching retention receipt because independent retry queues can reorder
delivery; selected implies successful retention, so the server accepts either arrival order. A
cleared report may arrive before the selected report it closes; projection ordering treats cleared as
terminal for that exact revision, so the delayed selected event remains historical and cannot restore
current effective state. A later matching receipt likewise cannot regress or restore the projection.

Neither state claims that a customer network boundary blocks public metadata fallback; v1 configures,
verifies and detects that fallback separately. It also does not claim that the customer materialiser
remains healthy after the plan-readiness decision.

An illustrative conforming record is:

```json
{
  "schemaId": "urn:brewmdm:protocol:homebrew-mirror-effective-report:v1",
  "protocolVersion": 1,
  "reportId": "018f3f66-2bd9-7b70-8000-000000000401",
  "instanceId": "00112233-4455-6677-8899-aabbccddeeff",
  "deviceId": "10112233-4455-6778-899a-bbccddeeff00",
  "effectiveState": "selected",
  "assignmentId": "018f3f66-2bd9-7b70-8000-000000000101",
  "assignmentRevision": 42,
  "materialisationPlanId": "018f3f66-2bd9-7b70-8000-000000000201",
  "materialisationPlanDigest": "uQgbRg2H75v55-0A0c8Rj9N4FhVAYQ2EqWPyZ0lQF7M",
  "assignmentDigest": "En3L4JmDTd5Y8a6ttdD0jwbhrKzls8M8e_ArG7oV5Wc",
  "transitionedAt": "2026-08-18T06:30:01Z"
}
```

The matching clear event uses a new `reportId`, the same immutable assignment tuple and digest,
`"effectiveState":"cleared"`, and the time the fail-closed clearing became durable. It is not an
arbitrary status or error channel.

## 5. Server validation, replay and projection

Receipt and effective-report routes authenticate the endpoint before decoding the body. The admitted
request carries the concrete session, key, endpoint and instance authority used by that authentication.
In one transaction the control plane:

1. locks and re-resolves that concrete device session, requiring it still to be active and unexpired
   and requiring its instance, endpoint and key custody to match the admitted authority;
2. requires body `instanceId` and `deviceId` to equal that revalidated authority;
3. resolves `assignmentId` in that same instance and requires every repeated assignment/plan identity
   value plus `assignmentDigest` to match its immutable stored assignment;
4. verifies that the authenticated endpoint belongs to the assignment's frozen target snapshot;
5. resolves the event UUID's immutable replay owner. The first use stores `(instanceId, deviceId,
   eventKind, eventUUID, exactBodyDigest)`; an exact retry must match every tuple member and the
   byte-identical body, while reuse under another instance, endpoint or event kind, or with different
   bytes, is a conflict;
6. appends the immutable event with a server-received timestamp; and
7. updates the endpoint projection only if the event's assignment revision and full identity equal
   the endpoint's current intended assignment.

The replay-owner check is shared by receipt and effective-report routes rather than scoped to one
group assignment or route table. It therefore cannot accept endpoint B's retry identity as endpoint A,
and a session admitted immediately before renewal or revocation cannot commit after losing its
instance-bound authority.

An unknown assignment, stale or substituted session, wrong instance or endpoint, mismatched tuple or
digest, reused event identity, or non-current revision is never projected as current evidence.
Identity or authorisation mismatches are rejected without event or projection mutation. An exact retry
under the same revalidated authority is idempotent and returns the original success. A well-formed
event for a known but superseded assignment may be retained as historical evidence, but it cannot
change intended, retained, selected, cleared or drift state for the current revision.

For one current exact identity, projection ordering is `cleared` above `selected` above `retained`.
A late receipt cannot demote selected evidence, and a delayed selected event cannot override terminal
cleared evidence. A higher revision never becomes retained, selected or cleared from a lower
revision's event, even if both assignments embed byte-identical Cut 1 configurations or refer to the
same materialisation plan. Current operation admission requires a selected projection for the exact
current intended revision; retained-only, cleared, stale and merely historical evidence are
inadmissible.

Endpoint-provided timestamps are evidence metadata only. They do not decide ordering, freshness,
authorisation or currentness; the server-received timestamp and immutable assignment revision do.

## 6. Bounds, schema and conformance

`schema/homebrew-mirror-assignment-limits.v1.json` is the sole numeric source for all three records. It
contains `formatVersion`, `protocolVersion`, `assignmentIngressBytes`, `reportIngressBytes`,
`nestingDepth`, `assignmentAggregateJsonNodes`, `reportAggregateJsonNodes`, `maximumSafeInteger`,
`uuidUTF8Bytes`, and `sha256Base64URLUTF8Bytes`. The assignment bounds accommodate exactly one Cut 1
configuration; report bounds accommodate only their fixed scalar records. There is no list or
operator-selected sizing decision.

The schema requires `assignmentRevision` to be at least 1 and at most the maximum safe integer.
`effectiveState` is the exact closed two-value enum `selected` or `cleared`. UUIDs use the protocol's
lowercase canonical UUID grammar. Digests use exactly 43 characters from
`A-Z a-z 0-9 _ -`, with no padding. Timestamps use the protocol's established RFC 3339 grammar.

All three strict decoders enforce raw ingress bytes, nesting depth, aggregate JSON nodes,
duplicate-member refusal, exact member sets, canonical unsigned integer spelling, lowercase UUIDs,
digest grammar and timestamps. The assignment decoder invokes the existing strict Cut 1 decoder for
the nested configuration rather than trusting generated deserialisation alone.

Shared valid vectors cover one assignment and its matching receipt plus selected and cleared effective
reports, byte-identical configuration under two distinct assignment revisions, reuse of one ready plan
by a later rollback assignment, and every legal receipt/selected/cleared arrival order. Digest fixtures
publish the exact identity-encoded assignment body bytes and their expected SHA-256 base64url value.

Shared invalid vectors cover every missing and unknown member; duplicate members at both object
levels; zero, fractional, exponent, signed and unsafe revisions; malformed or uppercase UUIDs;
short, long, padded and non-base64url digests; invalid timestamps; invalid effective states; an invalid
nested Cut 1 record; and each single-member instance, endpoint, assignment or plan identity mismatch
between an assignment and its reports. Every invalid vector must fail in all three languages.

Protocol conformance proves decoding, exact raw-byte hashing and identity comparison. Consumer
behavior tests separately prove authenticated endpoint targeting; rejection of transformed,
content-coded, weak-ETag and digest-mismatched delivery; atomic watermark/retention/selection/clearing;
higher-only advancement; byte-identical equal-revision idempotency; equal-different and lower-revision
refusal; delayed and concurrent delivery with the greatest durable revision winning; exact retries;
cross-instance, cross-endpoint, cross-kind and altered-body event-ID conflict; transaction-time session
renewal/revocation refusal; every report arrival order; stale-report non-projection; terminal clearing
despite delayed selected/receipt events; and two revisions with identical mirror coordinates remaining
distinct.

## 7. Consumer dispositions

- **Go/control-plane.** The cut adds generated types, strict decoders, assignment-body hashing and
  exact identity comparison. The BMC-0009.01 consumer lane must persist immutable raw assignment
  bytes and both digests, allocate non-reused IDs and globally monotonic revisions, authorise delivery
  against the frozen target snapshot, serve only the frozen identity representation, transactionally
  revalidate instance-bound session custody, bind event replay ownership to instance/endpoint/kind,
  project selected/cleared monotonically, and keep stale events out of the current projection.
- **Swift/macOS-agent.** The cut adds generated types, strict decoders and exact raw assignment-body
  hashing. The BMC-0009.01 endpoint lane must reject assignments from a non-pinned instance, enforce
  the durable highest-accepted watermark, atomically retain the raw bytes and identity tuple, select
  only a fully validated retained assignment, durably clear it on fail-closed loss, reuse event UUIDs
  and byte-identical bodies on retry, and never report a failed persistence, selection or clearing as
  retained/effective.
- **TypeScript.** The cut adds generated types, strict decoders, raw assignment-body hashing and
  conformance only. It adds no console authoring form, assignment mutation, endpoint projection or
  presentation.

The coordinated repin initially proves generated consumer compilation and protocol conformance only.
It does not prove either implementation repository reads, persists or projects these records.

## 8. Hash and revision consequences

The batch introduces three schema identities at protocol version 1. It does not change Cut 1's schema
identity, members, constants or URL grammar. It does not change any effective-policy `hashRevision`,
signed frame, signing purpose, operation record or acknowledgement record.

The new schemas and limits file change the binding-source fingerprint and generate matching Go, Swift
and TypeScript models, identifiers and constants. Package exports, conformance vectors and release
archive membership change with them. `pnpm release:prepare` refreshes the v1.0.0 archive and
`release/v1.0.0/SHA256SUMS` before the full protocol gate.

Because this repository is immutable per revision, Cut 3 produces one new commit SHA. The control
plane and macOS agent must both pin that exact SHA, with hidden case-insensitive old-SHA searches
proving no stale pin remains, before the cut is complete.

## 9. Deliberate exclusions

This batch adds no AC #11 public-metadata-fallback signal, provenance event, arbitrary status or error
text, materialiser credential, token, lease, job, object receipt, object digest, customer secret,
endpoint mirror credential, target selector, group membership, policy member, signature, signing
purpose, effective-policy field, capacity value, retention or eviction rule, recovery command,
observability stream, deployment behavior, console surface, or hosted-mirror mode.

It does not alter the four binding legal controls, Cut 1 fallback constants, formula-only scope,
customer byte custody, root-helper signing-only invariant, or upstream JWS and bottle-checksum trust.
The materialiser authority/lease design, credentialless endpoint decision, AC #11 detection path and
product implementation remain separate BMC-0009.01 work after this cut.
