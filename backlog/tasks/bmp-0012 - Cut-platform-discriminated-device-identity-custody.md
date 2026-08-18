---
id: BMP-0012
title: Cut platform-discriminated device identity custody
status: Parked
assignee: []
created_date: '2026-08-18 21:10'
updated_date: '2026-08-18 23:03'
labels:
  - v2
  - security
milestone: m-0
dependencies: []
type: feature
ordinal: 12000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The current device-enrollment-record:v1 custody constant is macOS-specific: system-keychain-root-helper/v1. BMP-0009 can carry a signed platform/prefix proposal without changing custody, but a Linux enrollment cannot truthfully inherit that constant. Define the separate immutable platform-discriminated custody authority after macos-agent BMA-0034 establishes the supported distro matrix and before any Linux completion is accepted. This task is not commissioned for a protocol cut in Wave 46.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A batch document is frozen before schema changes and names the exact platform/custody vocabulary and hash or version consequences
- [ ] #2 macOS retains system-keychain-root-helper/v1 and Linux uses a separately reviewed truthful custody variant derived from the BMA-0034 distro matrix rather than macOS field analogy
- [ ] #3 Claim, proposal, commitment, receipt, replay and managed-endpoint persistence require exact platform/custody equality before mutation
- [ ] #4 Linux enrollment completion remains refused until the reviewed Linux custody variant exists; no migration or default manufactures custody for existing rows
- [ ] #5 Both consumers are repinned and green, with read-versus-compile evidence stated explicitly
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
- [ ] #3 pnpm check
- [ ] #4 pnpm release:prepare
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 46 discovered this missing authority during BMP-0009 adversarial review. Backlog.md cannot encode a cross-repository dependency, so BMA-0034 is named in the description and this note rather than in dependencies. Concrete resume boundary: complete BMA-0034, design the Linux key-custody implementation from the supported distro matrix, obtain a fresh security PASS, then authorize a dedicated protocol cut. Until it lands, BMP-0009 challenge/completion must refuse platform=linux before enrollment mutation.

2026-08-19 (assistant, wave 47 preflight): the Definition of Done is DUPLICATED - items #3 and #4 repeat #1 (pnpm check) and #2 (pnpm release:prepare) exactly. Satisfying #1 and #2 satisfies #3 and #4; do not treat the pair as two separate gates or run the release preparation twice.
<!-- SECTION:NOTES:END -->
