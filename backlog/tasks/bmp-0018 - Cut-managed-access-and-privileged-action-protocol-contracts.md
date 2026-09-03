---
id: BMP-0018
title: Cut managed-access and privileged-action protocol contracts
status: Parked
assignee: []
created_date: '2026-08-25 23:09'
updated_date: '2026-09-03 21:27'
labels:
  - policy
  - security
  - protocol
dependencies: []
documentation:
  - >-
    https://github.com/m7kni/brewmdm-macos-agent/blob/main/docs/managed-access-privileged-action-protocol-contract.md
priority: high
type: feature
ordinal: 18000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Wave 70 cut. Freeze the batch document first, then add optional closed effective-policy managedAccess intent; new managed-brew-access.v1 request, reply, receipt and endpoint-status schema; managed-brew-access-limits.v1; strict Swift, Go and TypeScript generated surfaces and vectors. The sole initial action is managedAccessGroupReconcileV1. Audit-unavailable is structurally non-durable with no receipt. Generate and enforce the complete symbol list in the reviewed design, including privilegedActionMaximumLiveConnections, privilegedActionHandshakeFirstRequestDeadlineSeconds, privilegedActionAuditUnavailableMetricMaximum and canonicalPackageIdentityUtf8Bytes. Repin both consumers and prove every field and bound is read. Future MDM actions attach only as a new exact enum case/payload with fresh SECURITY review; never widen the initial case.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A frozen batch document enumerates the exact schema records, closed enums, impossible reply combinations, bounds and consumer dispositions before schema work
- [ ] #2 The effective-policy managedAccess term and managed-brew-access v1 request, reply, receipt and endpoint status are closed and strict in all three generated languages
- [ ] #3 The action enum contains only managedAccessGroupReconcileV1 and audit-unavailable requires durableDisposition false with a null receipt digest
- [ ] #4 All reviewed ManagedBrewAccessRuntimeLimitsV1 symbols, including the four post-correction symbols, are generated and proven enforced/read by Swift, Go and TypeScript
- [ ] #5 Both consumers pin the revision and focused production-path tests prove policy, receipt, status, refusal and bounds are consumed rather than merely compiled
- [ ] #6 The future MDM attachment rule is documented and enforced as a new separately reviewed action case and exact payload
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 69 review correction: the schema delta must use a bounded stable privilegedActionEnvelope; separate present and absent request variants; structural durable and audit-unavailable reply variants; no-reply pre-envelope termination cases; replay-conflict; exact caller UID/GID requirements and install-receipt teardown provenance; identity-free endpoint receipt-history uplink; humanAccountMinimumUid and namedLocalUserEntries limits; generated endpoint suffix constants; and conservative boot-epoch recovery markers. See the reviewed document for exact fields and ordering.

Wave 70 independent SECURITY/REVIEW verdict — 2026-08-27

VERDICT: BLOCK. The exact revised managed-access packet remains unsafe to cut. The reviewer found unresolved final-use authorization/TOCTOU binding, child-process custody enforcement, complete denial and broker state algebra, replay/receipt authority, and cross-language numeric-bound enforcement. Full evidence: `/private/tmp/wave70-managed-review.txt` in the Wave 70 execution environment. D4 disposition: excluded from the consolidated revision; no schema, generated binding, or pin change. Resume only by repairing every listed finding in the design and obtaining a fresh independent ALLOW.

Wave 87 Lane F frozen-contract attempt: BLOCK; no document or implementation source landed. The candidate document reached file SHA-256 a3abeb7e755a49da4f61e5ff85800024fc96d45b1496ae88ba7ec5b2448a19dc and exact diff SHA-256 4dc229c9a022a949bc8e2d7b8e68766021bbd1f53394022b47320afcde12f4ea. CodeRabbit completed against those stable bytes with six major blockers: neverCommissionedStatus must require proven absence of prior receipts and pending work plus an exact receiptHistory value; absent-action provenance must define source bytes and closed failure behavior for every owned-group, install-snapshot and install-receipt digest; privilegedActionReplyBytes must be strictly greater than the embedded privilegedActionReceiptBytes and both relationship and exact-bound tests are required; stable envelope and payload wire framing must define raw and JSON layout with truncated, extra and non-canonical vectors; canonicalPackageIdentity needs exact grammar, normalization and case rules, namespace mapping and rejection order before replay or containment; post-envelope partial payloads need exact reply, receipt, replay and budget semantics distinct from pre-envelope partial data. Earlier review passes found and repaired six majors, then one major and one minor; a later review attempt ended with a WebSocket failure and no verdict, and the final bounded retry produced the six blockers above. Independent SECURITY did not review the final blocked digest. The standing external contract conflict also remains: brokerPresentationOutputBytes and persisted broker bucket semantics must be reconciled rather than contradicted. The document delta was removed with apply_patch and the path now matches HEAD exactly. Resume by repairing all six findings and the external limit/state conflict in one frozen paper contract, then obtain fresh CodeRabbit completion and independent SECURITY ALLOW against the same stable digest before any protocol cut, generated binding, consumer pin, source implementation, release or activation. AC1-AC6 remain open.

Wave 88 Fable resolution attempt (2026-09-03): BLOCK. The required working artefact is codex/managed-access-contract-resolution.md (ignored), SHA-256 1cdc7d98e8f26bcb83f270fa72ac09fc61feca9c37363b3b32b992568df05ed3. Independent SECURITY review blocked implementation: commissioning is still ordered before complete payload/provenance/final authority; the draft claims impossible atomicity across OpenDirectory and filesystem state; the closed receipt index, provenance union, receipt schemas, digest preimages, reply framing, and broker-store bounds/boot/clock/eviction semantics are incomplete; tombstone retention and fresh-store activation remain owner decisions. No protocol bytes were changed. Exact resume boundary: Rob decides tombstone retention and fresh-store activation, then one consolidated standalone contract closes commissioning timing, cross-system crash algebra, every object/store grammar and digest, reply framing, broker bounds/clock/boot/eviction semantics, and full-input ASCII parsing. Only after completed CodeRabbit and independent SECURITY ALLOW may implementation begin.
<!-- SECTION:NOTES:END -->
