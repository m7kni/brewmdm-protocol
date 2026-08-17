---
id: BMP-0009
title: Cut platform and Homebrew prefix as immutable enrolment fields
status: To Do
assignee: []
created_date: '2026-08-17 09:15'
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
- [ ] #1 A batch document in docs/ is written and frozen first, naming the exact records, the enum vocabulary and the hash-revision consequences
- [ ] #2 Platform is a closed enum in the schema and the strict decoders reject an out-of-vocabulary value rather than defaulting it
- [ ] #3 Both fields are carried in the signed enrolment record so their value is attested rather than self-reported after the fact
- [ ] #4 The prefix field is validated at enrolment as an absolute, non-symlink path, and a test proves a relative or symlinked value is rejected
- [ ] #5 Attempting to change either field after enrolment is refused, proven by a test exercising the real decoder rather than a permissive double
- [ ] #6 Both consumers are repinned and green, and the report states which contracts are proven read versus only proven compiled
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
