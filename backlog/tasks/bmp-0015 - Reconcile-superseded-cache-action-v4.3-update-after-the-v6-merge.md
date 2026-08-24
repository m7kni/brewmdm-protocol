---
id: BMP-0015
title: Reconcile superseded cache action v4.3 update after the v6 merge
status: Done
assignee: []
created_date: '2026-08-24 09:36'
updated_date: '2026-08-24 13:35'
labels: []
dependencies: []
references:
  - 'https://github.com/m7kni/brewmdm-protocol/pull/23'
  - 'https://github.com/m7kni/brewmdm-protocol/pull/26'
priority: medium
type: bug
ordinal: 15000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The cache action v4.3 update cannot rebase after cache action v6 merged in pull request 26. Determine whether the older update is superseded or needs a compatible successor; retain dependency-update CI coverage.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The intended cache action version is explicitly reconciled against the merged v6 update
- [x] #2 A current-base pull request or documented replacement passes protocol CI
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 64 reconciled the stale v4.3 request as superseded by the already merged v6 action and current green replacement. No downgrade or separate v4.3 change was made. Current head 82c5e22702f95cf72d5963c47d52c81766d51843 passed exact-head CI run 32731111532.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Done in wave 64 by documented supersession: merged v6/current replacement is green at 82c5e22702f95cf72d5963c47d52c81766d51843, run 32731111532.
<!-- SECTION:FINAL_SUMMARY:END -->
