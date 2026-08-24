---
id: BMP-0014
title: Resolve pnpm action setup v6 workflow startup failure
status: Parked
assignee: []
created_date: '2026-08-24 09:34'
updated_date: '2026-08-24 13:35'
labels: []
dependencies: []
references:
  - 'https://github.com/m7kni/brewmdm-protocol/pull/22'
  - 'https://github.com/m7kni/brewmdm-protocol/actions/runs/32712247854'
priority: medium
type: bug
ordinal: 14000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
After a clean rebase, the pnpm action setup v6 update triggered CI run 32712247854, which failed before any job started because of a workflow file issue. Determine the action or workflow compatibility problem and retain the CI gate.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The protocol CI workflow starts successfully with the intended pnpm action setup version
- [ ] #2 All required protocol checks pass for pull request 22 or its successor
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 64 attempted the intended pnpm/action-setup v6.0.10 pin in all workflow uses. Exact-head run 32730758113 failed at workflow startup with no jobs. The pin was reverted to known-working v6.0.9; successor head 82c5e22702f95cf72d5963c47d52c81766d51843 passed run 32731111532. Resume when the intended v6.0.10 action revision can start a real protocol workflow; do not treat the v6.0.9 restoration as satisfying AC1 or AC2.
<!-- SECTION:NOTES:END -->
