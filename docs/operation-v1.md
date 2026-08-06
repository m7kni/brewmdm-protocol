# Operation v1

Operation v1 is the closed remote-delivery vocabulary for a typed Homebrew
operation. It is not a command runner: the only operation values are install,
upgrade and uninstall, each with a `HomebrewPackageReferenceV1` target.

`OperationRequestV1` carries the immutable Owner operation and its target
snapshot digest. `OperationTargetSnapshotV1` orders exact endpoint/key/
fingerprint/authority bindings by endpoint ID; it deliberately contains no
device session. An `OperationOfferV1` is stable for one delivery attempt and
uses a distinct delivery-attempt ID. Its digest is calculated over the offer
without the `offerDigest` member.

Offers are the only stream or long-poll payload. Acknowledgement, start, output
chunks and result messages are HTTP-shaped request/receipt pairs. Exact replay
uses the same immutable message; unequal reuse is an application conflict.

`OperationOutputManifestV1` is embedded in the result. Initially a valid
zero-chunk `not-captured` manifest is used. `OperationResultV1` references the
durable containment-report digest and never restates containment classification
or arbitrary execution output. Output chunks are redacted before this protocol.

`OperationJournalRecordV1` is local replay evidence only. Its phase-presence
rules prevent a record from claiming preflight, start, or terminal evidence that
is not durable. It is never server authority or process-launch authority.

All values decode as closed objects. Canonical bytes are domain-separated,
length-framed `brewmdm.operation` frames containing the exact schema ID and
sorted canonical JSON payload. The authoritative limits are `command-limits`,
`operation-output-limits`, and `operation-transport-limits`; consumers must not
copy those bounds.
