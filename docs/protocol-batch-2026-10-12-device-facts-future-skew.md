# Protocol batch: device-facts future-skew bound, 2026-10-12

## Status and revision boundary

This document freezes the batch before any limits or binding change. It adds one numeric bound to
`schema/device-facts-limits.v1.json` and nothing else. The device-facts wire schema, its hash
revision `brewmdm.device-facts/v1`, the strict decoders and every vector are unchanged: every
document valid before this batch is still valid to the decoders, and its canonical bytes and digest
do not change. This is a minor release under `docs/compatibility.md`.

Tracked as BMP-0027 (commission the device-facts future-skew bound). The consumer that needs it is
the control plane's BMC-0258 (refuse future-dated device-facts reports that pin the head).

## Problem

The control plane keeps one current device-facts head per device and orders reports by
`collectedAt`. A report stamped far in the future becomes the head, and every later legitimate
report then looks older and cannot displace it. The device clock is the only source of
`collectedAt`, so a misconfigured clock or a hostile endpoint can freeze what the console shows
for that device.

## Record

| Key | Value | Unit |
| --- | --- | --- |
| `maximumFutureSkewSeconds` | 300 | seconds |

A receiver refuses a device-facts report whose `collectedAt` is later than the receiver's own
accept time plus `maximumFutureSkewSeconds`. A report exactly at the bound is accepted. The
comparison uses the receiver's clock at the moment it accepts the request; it is a receiver
admission rule, not a property of the document, so the strict decoders do not and cannot apply it.

The bound lives in the limits file and nowhere else. A receiver reads it from the generated
binding (`DeviceFactsV1MaximumFutureSkewSeconds` in Go, `DeviceFactsLimitsV1.maximumFutureSkewSeconds`
in Swift, `deviceFactsLimitsV1.maximumFutureSkewSeconds` in TypeScript) and carries no fallback
literal of its own.

## Rationale for 300 seconds

Five minutes absorbs ordinary NTP drift and the time between collection and submission on a slow
or briefly offline link, while keeping the window in which a future-dated report can hold the
head short enough that the next legitimate report displaces it within one ordinary reporting
cycle. The value is the owner's decision for this batch.

## Deliberately not in this batch

- **No past-age bound.** An old `collectedAt` cannot pin the head, because a later legitimate
  report always supersedes it; refusing old reports would only lose evidence collected while a
  device was offline.
- **No agent behaviour change.** The macOS agent neither applies nor reports against this bound.
  It keeps stamping `collectedAt` from its own clock. Its repin onto this revision is a separate
  follow-up and carries no code change.
- No schema, hash-revision, decoder or vector change.

## Consumer dispositions

- Go, control plane: in scope as BMC-0258. Device-facts ingestion refuses a report beyond the
  bound before any observation or head write, reading the generated Go constant.
- Swift, macOS agent: re-validated and unaffected. The new constant is additive on
  `DeviceFactsLimitsV1`; nothing in the agent reads it. Repin deferred to a follow-up.
- TypeScript: additive member on `deviceFactsLimitsV1`; no reader.

## Verification

A test in each language asserts the generated `maximumFutureSkewSeconds` equals the value in
`schema/device-facts-limits.v1.json`. `just release-prepare` regenerates the release archive and
checksum manifest, and `just check` passes on the cut revision.
