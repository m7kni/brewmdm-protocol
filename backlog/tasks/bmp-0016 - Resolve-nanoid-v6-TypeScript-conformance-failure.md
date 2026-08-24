---
id: BMP-0016
title: Resolve nanoid v6 TypeScript conformance failure
status: To Do
assignee: []
created_date: '2026-08-24 14:06'
labels: []
dependencies: []
references:
  - 'https://github.com/m7kni/brewmdm-protocol/pull/27'
priority: medium
type: bug
ordinal: 16000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Renovate pull request 27 updates nanoid to v6. Its last complete run passed every protocol job except TypeScript conformance. Rebase onto current main before diagnosis: the recorded head 84486e4517dc370350b01ff5215b22deb95467a3 is based on stale protocol history, so the failure must be re-derived rather than copied forward. Repair only the dependency compatibility surface; do not loosen strict decoding, generated bindings, release custody, or the frozen protocol contract.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The dependency branch is rebased onto current main and the exact failing TypeScript step is re-derived
- [ ] #2 TypeScript conformance passes with nanoid v6 without weakening strict decoding, generation, or release policy
- [ ] #3 All required protocol checks pass at the final pull-request head
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
