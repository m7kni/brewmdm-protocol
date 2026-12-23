---
kind: reference
reader: integrator
---

# Operation v1

Operation v1 is the closed remote-delivery vocabulary for a typed Homebrew
operation. It is not a command runner: the only operation values are install,
upgrade and uninstall, each with a `HomebrewPackageReferenceV1` target.

`OperationRequestV1` carries the immutable Owner operation and its target
snapshot digest, but no policy identity. `OperationTargetSnapshotV1` orders
closed `{ targetBinding, policyIdentity }` entries by endpoint ID: every
selected endpoint is therefore bound to its own exact policy identity as well
as its endpoint/key/fingerprint/authority binding. It deliberately contains no
device session. An `OperationOfferV1` is stable for one delivery attempt,
retains that target's policy identity, and uses a distinct delivery-attempt ID.
Its digest is calculated over the offer without the `offerDigest` member.
Local construction takes an `OperationOfferDraftV1`: the builder fixes the
versioned envelope and computes `offerDigest`, so no placeholder digest is
accepted or needed.

Offers are the only stream or long-poll payload. Acknowledgement, start, output
chunks and result messages are HTTP-shaped request/receipt pairs. Exact replay
uses the same immutable message; unequal reuse is an application conflict.

`OperationOutputManifestV1` is embedded in the result. A `not-captured`
manifest has zero chunks, zero redacted bytes, and `truncated: false`. Both
`captured` and `truncated` manifests have exactly one chunk: that chunk is the
UTF-8 canonical JSON payload of `OperationOutputSummaryV1`, not arbitrary
Homebrew output. Its `aggregateDigest` is SHA-256 of that payload, its only
`chunkDigests` member binds the same payload, and `redactedBytes` is the byte
length after redaction. `OperationResultV1` references the durable
containment-report digest and never restates containment classification or raw
execution output.

`OperationOutputSummaryV1` is a closed object with schema ID
`urn:brewmdm:protocol:operation-output-summary:v1` and protocol version `1`.
It contains lexicographically sorted, duplicate-free `stdoutCategories` and
`stderrCategories` sets, plus a closed `termination` value. The category and
termination vocabularies are defined by
`operation-output-summary.v1.schema.json`; unknown output is represented only
by `unrecognised`. The reviewed redaction gateway classifies data before this
summary is encoded, so raw output and values removed by redaction never enter
the protocol.

Categories are `progress-download`, `progress-install`, `progress-upgrade`,
`progress-uninstall`, `progress-pour`, `progress-link`, `progress-cleanup`,
`failure-package-unavailable`, `failure-not-installed`,
`failure-already-installed`, `failure-dependency`, `failure-download`,
`failure-checksum`, `failure-permission`, `failure-network`,
`failure-generic`, `failure-missing-bottle`, `warning`, and `unrecognised`.
Termination is exactly one
of `succeeded`, `exited-nonzero`, `terminated`, `timed-out`, `cancelled`, or
`io-failed`.

An endpoint sends `failure-missing-bottle` only to a server that named it in the
`BrewMDM-Output-Categories` header of an operation poll response or of the
operation stream's upgrade response. See
[the missing bottle category](protocol-batch-2026-12-24-missing-bottle-category.md).

`OperationJournalRecordV1` is local replay evidence only. Its phase-presence
rules and closed terminal disposition/failure-reason matrix prevent a record
from claiming preflight, start, report, result, or failure evidence that is not
durable. A completed/result-pending record may omit a start receipt only when
the mandatory containment report is the evidence for a report-classified
prelaunch denial. Its required `outputCaptureStarted` flag is false before a
start is accepted and for every `prelaunch-failed` terminal record; later
states may record either value. A false flag requires `nextOutputOrdinal: 0`,
so durable output evidence cannot precede capture. It is never server authority
or process-launch authority.

`OperationFailureRequestV1` and `OperationFailureReceiptV1` provide the
no-report terminal-failure path. They bind the operation, delivery attempt,
offer, and journal to a `stage` and `failureReason`; the request records
`failedAt`, while the receipt fixes `targetState` to `failed` and records
`acceptedAt`. The only stage/reason pairs are:

- `prelaunch`: `target-authority-changed`, `policy-refresh-unavailable`,
  `policy-changed`, `authoritative-state-unavailable`, `mirror-admission-refused`
  or `mirror-admission-unavailable` (the last two from
  `protocol-batch-2026-11-29-homebrew-mirror-artefact-admission.md`).
- `post-start`: `target-authority-changed`, `policy-changed`,
  `authoritative-state-unavailable`, or
  `report-construction-or-reservation-unavailable`.

Neither failure message carries a containment report, output, start, or
post-state field. `OperationResultV1` remains the report-backed path,
including a report-classified prelaunch denial that has no start receipt.
Replay/conflict handling and whether a state admits a stage are service-layer
decisions; this protocol only validates the closed message shapes.

All values decode as closed objects. Canonical bytes are domain-separated,
length-framed `brewmdm.operation` frames containing the exact schema ID and
sorted canonical JSON payload. The authoritative limits are `command-limits`,
`operation-output-limits`, and `operation-transport-limits`; consumers must not
copy those bounds.
