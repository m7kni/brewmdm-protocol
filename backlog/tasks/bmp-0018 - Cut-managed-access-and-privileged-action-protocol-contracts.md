---
id: BMP-0018
title: Cut managed-access and privileged-action protocol contracts
status: Parked
assignee: []
created_date: '2026-08-25 23:09'
updated_date: '2026-08-27 06:47'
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
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 69 review correction: the schema delta must use a bounded stable privilegedActionEnvelope; separate present and absent request variants; structural durable and audit-unavailable reply variants; no-reply pre-envelope termination cases; replay-conflict; exact caller UID/GID requirements and install-receipt teardown provenance; identity-free endpoint receipt-history uplink; humanAccountMinimumUid and namedLocalUserEntries limits; generated endpoint suffix constants; and conservative boot-epoch recovery markers. See the reviewed document for exact fields and ordering.

Wave 70 independent SECURITY/REVIEW verdict — 2026-08-27

VERDICT: BLOCK. The exact revised managed-access packet remains unsafe to cut. The reviewer found unresolved final-use authorization/TOCTOU binding, child-process custody enforcement, complete denial and broker state algebra, replay/receipt authority, and cross-language numeric-bound enforcement. Full evidence: `/private/tmp/wave70-managed-review.txt` in the Wave 70 execution environment. D4 disposition: excluded from the consolidated revision; no schema, generated binding, or pin change. Resume only by repairing every listed finding in the design and obtaining a fresh independent ALLOW.
<!-- SECTION:NOTES:END -->
