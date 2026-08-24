---
id: BMP-0015
title: Reconcile superseded cache action v4.3 update after the v6 merge
status: To Do
assignee: []
created_date: '2026-08-24 09:36'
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
- [ ] #1 The intended cache action version is explicitly reconciled against the merged v6 update
- [ ] #2 A current-base pull request or documented replacement passes protocol CI
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
