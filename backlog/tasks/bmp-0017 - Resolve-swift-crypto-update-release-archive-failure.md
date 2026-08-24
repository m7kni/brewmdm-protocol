---
id: BMP-0017
title: Resolve swift-crypto update release-archive failure
status: To Do
assignee: []
created_date: '2026-08-24 14:06'
labels: []
dependencies: []
references:
  - 'https://github.com/m7kni/brewmdm-protocol/pull/30'
priority: medium
type: bug
ordinal: 17000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Renovate pull request 30 updates the swift-crypto package declaration. Its last complete run passed schema, generation, Go, TypeScript, and both Swift platform conformance jobs but failed Release archive. Rebase onto current main before diagnosis: the recorded head 2bcb7ed8274d8aa82889f5545221bf0419ddea34 is stale. Preserve the immutable protocol revision and release-artifact custody rules; do not make a protocol revision to accommodate a dependency-only update.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The dependency branch is rebased onto current main and the exact release-archive failure is re-derived
- [ ] #2 Release archive passes with the intended swift-crypto declaration without weakening package or release custody
- [ ] #3 All required protocol checks pass at the final pull-request head
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
