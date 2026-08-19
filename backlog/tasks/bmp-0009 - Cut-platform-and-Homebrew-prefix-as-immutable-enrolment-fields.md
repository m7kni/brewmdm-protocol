---
id: BMP-0009
title: Cut platform and Homebrew prefix as immutable enrolment fields
status: Done
assignee: []
created_date: '2026-08-17 09:15'
updated_date: '2026-08-19 07:26'
labels:
  - v2
milestone: m-0
dependencies: []
type: feature
ordinal: 9000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Phase 2 of the v2 Linux programme (BMC-0044). Implements decisions D7 and D9.

## The gap

**There is no platform discriminator anywhere in the system today.** `managed_endpoints` is `id, name, placement, endpoint_update_variant, status, created_at, revoked_at` — no OS column — and the enrolment schemas carry no platform field. Every downstream feature (policy targeting, catalogue, rollout rings, containment) implicitly assumes one platform.

## What is cut

Two fields, both set at enrolment, both immutable afterwards, both authority-grade:

- **Platform.** An enum, not a free string. Sourced from the signed enrolment record, never from later self-reporting.
- **Homebrew prefix.** D7 settled on pinned-at-enrolment rather than a hardcoded constant, because workstations are a possible later target and per-user prefixes are normal on Linux. macOS hardcodes `/opt/homebrew` as a security property — it is the only pathname passed to `open`, with everything below it descriptor-relative. Pinning preserves that property per device while allowing the value to differ.

Measured on Linux: the default prefix is `/home/linuxbrew/.linuxbrew`, owned by the installing user, with `/home/linuxbrew` itself root-owned.

## Why both in one cut

They are the same shape — immutable enrolment facts consumed by the same code paths — and each protocol cut costs a repin across 37 pins in macos-agent and 12 in control-plane. **Consider cutting this with the device-facts union and catalogue availability as one batch** rather than three repin cycles; that is a wave-scoping call, not a constraint here.

## Rejected

Deriving platform from the device-facts jsonb. `db/schema/102_device_facts.sql` states in a comment that extracted fact columns are **not** used for authority, admission, policy or trust decisions. Platform must be authority-grade because policy targeting and update eligibility key off it. Devices that have not yet reported would also have no platform at all.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A batch document in docs/ is written and frozen first, naming the exact records, the enum vocabulary and the hash-revision consequences
- [x] #2 Platform is a closed enum in the schema and the strict decoders reject an out-of-vocabulary value rather than defaulting it
- [x] #3 Both fields are carried in the signed enrolment record so their value is attested rather than self-reported after the fact
- [x] #4 The prefix field is validated at enrolment as an absolute, non-symlink path, and a test proves a relative or symlinked value is rejected
- [x] #5 Attempting to change either field after enrolment is refused, proven by a test exercising the real decoder rather than a permissive double
- [x] #6 Both consumers are repinned and green, and the report states which contracts are proven read versus only proven compiled
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 46 landed the protocol contract in batched revision 1b8999d and exact-head protocol CI run 32191031759 succeeded. The frozen design and strict bindings prove the closed platform vocabulary and signed platform/prefix fields. AC #4 and #5 deliberately remain unchecked because the macOS consumer review found the authority-grade enrollment implementation incomplete: the request still binds literal {}, no descriptor-relative no-follow topology validation/recheck exists, and the committed pair is not persisted in immutable local binding state. Security verdict: BLOCK C0/H2/M1/L0. Concrete resume boundary: implement canonical strict proposal bytes; stable descriptor/device/inode validation and immediate recheck; exact challenge/body/pair equality; immutable binding/replay equality; real symlink and substitution tests; then obtain a fresh security PASS and land both counted consumer repins with exact-head CI. The signing-only root-helper boundary remains preserved.

2026-08-19 (assistant, wave 47 preflight): the endpoint work this task's remaining criteria depend on is now owned by macos-agent task BMA-0038, 'Implement authority-grade macOS enrolment binding for the immutable platform and prefix contract'. Until 2026-08-19 that work existed only as prose in these implementation notes and NO task owned it, so three parked protocol items plus BMA-0032 and both consumer repins were queued behind untracked work. Backlog.md cannot encode a cross-repository dependency, so the edge is recorded here rather than in the dependencies field.

Wave 47 BMA-0038 security PASS established descriptor-relative no-follow absolute-prefix validation with real symlink/substitution rejection, exact signed proposal/challenge/body/platform/prefix equality, immutable local binding, and replay refusal. Control-plane migration 144 stores the signed pair and real authenticated transport proves application-role store updates are refused. Both consumers repinned to 1b8999d and exact-head CI is green: macos-agent eb5ef50a91ab8a1df9b99de4c576aa202fad6614 run 32206136059; control-plane 7ead1ca3a9792327a255cd535d125f71b5195587 run 32209576686. The proposal decoder and commitment fields are runtime-read; unrelated contracts in the batch are compile/test-fixture-only.

Cross-repository dependency reconciliation: control-plane BMC-0044.02 is the consumer seam for persisting and refusing mutation of the signed platform/prefix pair. Backlog cannot encode the cross-board edge; BMC-0044.02 records the reciprocal note.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Wave 47 closed the endpoint authority gap behind the protocol cut. The macOS consumer validates and immutably binds the signed platform/prefix pair; the control plane stores it transactionally and refuses mutation at the real application-role boundary. Both consumers are repinned and exact-head green.
<!-- SECTION:FINAL_SUMMARY:END -->
