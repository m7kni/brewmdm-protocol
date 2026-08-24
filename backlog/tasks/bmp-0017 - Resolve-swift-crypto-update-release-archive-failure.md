---
id: BMP-0017
title: Resolve swift-crypto update release-archive failure
status: Done
assignee: []
created_date: '2026-08-24 14:06'
updated_date: '2026-08-24 17:12'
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
- [x] #1 The dependency branch is rebased onto current main and the exact release-archive failure is re-derived
- [x] #2 Release archive passes with the intended swift-crypto declaration without weakening package or release custody
- [x] #3 All required protocol checks pass at the final pull-request head
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 65 completion: PR #30 moved from stale start head 2bcb7ed8274d8aa82889f5545221bf0419ddea34 to current-base final head c54abe4821a1460da010749f2c262370730468be. The exact release-archive failure was a stale release/v1.0.0/SHA256SUMS entry after the intended swift-crypto package-declaration update. pnpm release:prepare regenerated only that checksum file and pnpm release:check passed; no protocol revision, schema, release-custody weakening, or consumer pin change occurred. Final pull-request CI run 32751957889 passed every protocol job and the PR merged as 278f225f080bff8e129ef412de1abac7ca36b2b2. Root then ran literal pnpm check on combined final protocol main and it exited 0, including 211 TypeScript tests and 136 Swift tests. The frozen protocol pin remains 1b8999df67e7f45f3a2b829b042a6509a9a9949d.
<!-- SECTION:NOTES:END -->
