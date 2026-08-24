---
id: BMP-0013
title: Resolve Vitest update rebase conflict and release-age policy block
status: Done
assignee: []
created_date: '2026-08-24 09:21'
updated_date: '2026-08-24 13:35'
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
- [x] #1 The update rebases cleanly onto the current protocol main branch
- [x] #2 The resulting lockfile passes the configured minimum release-age policy
- [x] #3 Protocol CI passes for pull request 29 or its successor
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 64 landed Vitest 4.1.11 with its regenerated lockfile. pnpm check, minimum-release-age policy, generation, type, package, and release checks passed locally. PR 29 was superseded by main; current head 82c5e22702f95cf72d5963c47d52c81766d51843 passed exact-head CI run 32731111532.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Done in wave 64 at successor head 82c5e22702f95cf72d5963c47d52c81766d51843; exact-head CI run 32731111532 succeeded.
<!-- SECTION:FINAL_SUMMARY:END -->
