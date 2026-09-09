---
id: BMP-0018
title: Cut managed-access and privileged-action protocol contracts
status: Parked
assignee: []
created_date: '2026-08-25 23:09'
updated_date: '2026-09-09 17:33'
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

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Wave 89: incorporate the three recorded owner decisions without reopening them, replace the blocked overlay with one consolidated self-contained contract resolving all seven review findings, and stop before immutable schema work unless a fresh completed independent review returns ALLOW.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 69 review correction: the schema delta must use a bounded stable privilegedActionEnvelope; separate present and absent request variants; structural durable and audit-unavailable reply variants; no-reply pre-envelope termination cases; replay-conflict; exact caller UID/GID requirements and install-receipt teardown provenance; identity-free endpoint receipt-history uplink; humanAccountMinimumUid and namedLocalUserEntries limits; generated endpoint suffix constants; and conservative boot-epoch recovery markers. See the reviewed document for exact fields and ordering.

Wave 70 independent SECURITY/REVIEW verdict — 2026-08-27

VERDICT: BLOCK. The exact revised managed-access packet remains unsafe to cut. The reviewer found unresolved final-use authorization/TOCTOU binding, child-process custody enforcement, complete denial and broker state algebra, replay/receipt authority, and cross-language numeric-bound enforcement. Full evidence: `/private/tmp/wave70-managed-review.txt` in the Wave 70 execution environment. D4 disposition: excluded from the consolidated revision; no schema, generated binding, or pin change. Resume only by repairing every listed finding in the design and obtaining a fresh independent ALLOW.

Wave 87 Lane F frozen-contract attempt: BLOCK; no document or implementation source landed. The candidate document reached file SHA-256 a3abeb7e755a49da4f61e5ff85800024fc96d45b1496ae88ba7ec5b2448a19dc and exact diff SHA-256 4dc229c9a022a949bc8e2d7b8e68766021bbd1f53394022b47320afcde12f4ea. CodeRabbit completed against those stable bytes with six major blockers: neverCommissionedStatus must require proven absence of prior receipts and pending work plus an exact receiptHistory value; absent-action provenance must define source bytes and closed failure behavior for every owned-group, install-snapshot and install-receipt digest; privilegedActionReplyBytes must be strictly greater than the embedded privilegedActionReceiptBytes and both relationship and exact-bound tests are required; stable envelope and payload wire framing must define raw and JSON layout with truncated, extra and non-canonical vectors; canonicalPackageIdentity needs exact grammar, normalization and case rules, namespace mapping and rejection order before replay or containment; post-envelope partial payloads need exact reply, receipt, replay and budget semantics distinct from pre-envelope partial data. Earlier review passes found and repaired six majors, then one major and one minor; a later review attempt ended with a WebSocket failure and no verdict, and the final bounded retry produced the six blockers above. Independent SECURITY did not review the final blocked digest. The standing external contract conflict also remains: brokerPresentationOutputBytes and persisted broker bucket semantics must be reconciled rather than contradicted. The document delta was removed with apply_patch and the path now matches HEAD exactly. Resume by repairing all six findings and the external limit/state conflict in one frozen paper contract, then obtain fresh CodeRabbit completion and independent SECURITY ALLOW against the same stable digest before any protocol cut, generated binding, consumer pin, source implementation, release or activation. AC1-AC6 remain open.

Wave 88 Fable resolution attempt (2026-09-03): BLOCK. The required working artefact is codex/managed-access-contract-resolution.md (ignored), SHA-256 1cdc7d98e8f26bcb83f270fa72ac09fc61feca9c37363b3b32b992568df05ed3. Independent SECURITY review blocked implementation: commissioning is still ordered before complete payload/provenance/final authority; the draft claims impossible atomicity across OpenDirectory and filesystem state; the closed receipt index, provenance union, receipt schemas, digest preimages, reply framing, and broker-store bounds/boot/clock/eviction semantics are incomplete; tombstone retention and fresh-store activation remain owner decisions. No protocol bytes were changed. Exact resume boundary: Rob decides tombstone retention and fresh-store activation, then one consolidated standalone contract closes commissioning timing, cross-system crash algebra, every object/store grammar and digest, reply framing, broker bounds/clock/boot/eviction semantics, and full-input ASCII parsing. Only after completed CodeRabbit and independent SECURITY ALLOW may implementation begin.

OWNER DECISIONS, main thread 2026-09-03. The wave 88 Fable run returned BLOCK and named two owner decisions plus one lesser one. All three are decided here. They are not open questions any more and must not be re-raised.

DECISION 1 - expired request-ID tombstone retention and its capacity relationship.

Retention is exactly the request-ID validity window. No grace, no extension, no sliding. The reasoning is that a tombstone protects against replay of a request ID, and an expired request ID is already refused on its own expiry, so the tombstone stops being load-bearing at precisely the moment the ID does. Any retention longer than the window is storage spent protecting nothing; any retention shorter opens a window where a still-valid ID has no tombstone.

Capacity is the authority, not time. The store carries a frozen maximum entry count AND a frozen maximum byte size, both in the contract.

A tombstone is NEVER evicted to make room. Eviction applies only to entries whose request ID has already expired - entries that can no longer protect anything. When the store is full of unexpired tombstones the endpoint REFUSES new reservations with an explicit exhausted-store refusal. It does not evict, does not overwrite oldest, and does not degrade to accepting unprotected requests. An eviction policy that can drop a live tombstone is a replay window with a scheduler, and it would fail open silently, which is the exact shape this project forbids.

The capacity relationship is exact and must be proved in the contract, not asserted: capacity must exceed the maximum number of request IDs issuable within one validity window at the contract own rate limit. That makes exhaustion by legitimate traffic impossible by construction, so an exhausted store is always evidence of abuse or misconfiguration and never of normal load. State the arithmetic in the contract so a reviewer can check it rather than trust it.

DECISION 2 - fresh broker-store activation and recovery semantics.

A fresh store is legitimate at installation/bootstrap ONLY. It is created there explicitly, exactly once, and records the install identity it was created under.

At every other moment an absent, unreadable, truncated or identity-mismatched store is a FAULT, not a fresh store. The endpoint refuses all managed-access operations and reports the fault. It never self-heals by creating a new store. This is the decisive point: if a fresh store started permissive - empty history read as nothing spent and therefore full budget - then deleting the store would reset every rate limit and reopen every replay. Absence becoming zero is precisely the failure the non-negotiable boundary already forbids, and a store that recreates itself is that failure wearing a different hat.

There is no repair-by-inference and no partial adoption. The only recovery from a faulted store is explicit uninstall and re-enrolment. That is not a new rule - it is the same rule the enrolment binding already follows, where any origin or binding change fails closed and requires explicit uninstall and re-enrolment. Consistency with the existing custody contract is the argument: an endpoint should have exactly one recovery story, not two.

Boot identity: a per-boot budget resets only when the kernel boot identifier genuinely changes, read from a source a non-root caller cannot forge. An absent or unreadable boot identifier is a fault, not a new boot. A boot identifier that regresses or wraps is a fault, not a reset.

DECISION 3 - locally rendered presentationCode prose. This blocked only presentation integration, not the security contract, and it is decided the same way. The PROTOCOL freezes the closed presentationCode vocabulary and nothing else; the CONSUMER owns the words. Freezing English prose into an immutable protocol revision makes it unlocalisable and unfixable without a new revision, and a typo would then be permanent. The agent renders the prose for its code.

The common shape of all three, and the thing to check any future contract question against: absence is never zero, exhaustion refuses rather than evicts, and recovery is uninstall rather than repair.

The other seven blockers in codex/managed-access-contract-resolution.md are contract WORK, not decisions, and are not blocked on Rob.

Wave 89 fresh independent SECURITY verdict: BLOCK on exact ignored working-paper SHA-256 28e1b6798dbaff43481aa5c474f6a3e71c547beaa9a70024a534763c721810f1. The candidate incorporated the three owner decisions without reopening them, but eight contract gaps remain: (1) distinct post-limit request IDs can exhaust both durable stores because refused IDs consume entries without matching debits; (2) the broker has no generated pre-reservation connection cap or first-request deadline; (3) final root-account revalidation does not re-enumerate the complete eligible set and can certify a stale or duplicate projection; (4) retained pre-authority refusals have no legal never-commissioned endpoint-status representation; (5) the exact package-policy authorization predicate for install/uninstall is absent; (6) the security-critical permit grammar and issue/revoke transitions are undefined; (7) managed-shell-configuration-present has no observation source, predicate, bounds or transitions; and (8) storeSequence initialization, advancement, exhaustion and wrap behavior are unspecified. No schema, vector, generated binding, consumer pin or source cut was made. Exact resume: repair all eight findings in the consolidated paper, preserve the owner decisions already recorded here, produce a new stable digest, and obtain a fresh independent SECURITY ALLOW against those identical bytes before any immutable revision or implementation work.

Wave 103 accepted doc-0003 G3 obligation: before any protocol cut, freeze the bounded managed-action packet with exact admission and terminal-state algebra, generated connection and first-request bounds, permit grammar and transitions, final account revalidation, package-policy predicates, durable budgets, storeSequence, boot, clock, and recovery semantics. Preserve every recorded owner decision and obtain fresh independent ALLOW. No implementation is commissioned in this wave.
<!-- SECTION:NOTES:END -->
