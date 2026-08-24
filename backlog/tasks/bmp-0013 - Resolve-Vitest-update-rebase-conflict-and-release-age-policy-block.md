---
id: BMP-0013
title: Resolve Vitest update rebase conflict and release-age policy block
status: To Do
assignee: []
created_date: '2026-08-24 09:21'
labels: []
dependencies: []
references:
  - 'https://github.com/m7kni/brewmdm-protocol/pull/29'
  - 'https://github.com/m7kni/brewmdm-protocol/actions/runs/32149509216'
priority: medium
type: bug
ordinal: 13000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The Vitest 4.1.11 update cannot be rebased automatically onto the current protocol base, and its prior CI run rejected lockfile entries under the minimum release-age policy. Reconcile the dependency update without relaxing supply-chain policy.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The update rebases cleanly onto the current protocol main branch
- [ ] #2 The resulting lockfile passes the configured minimum release-age policy
- [ ] #3 Protocol CI passes for pull request 29 or its successor
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
