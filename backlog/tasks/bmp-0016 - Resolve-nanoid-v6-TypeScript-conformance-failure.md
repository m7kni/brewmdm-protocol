---
id: BMP-0016
title: Resolve nanoid v6 TypeScript conformance failure
status: Done
assignee: []
created_date: '2026-08-24 14:06'
updated_date: '2026-08-24 17:12'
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
- [x] #1 The dependency branch is rebased onto current main and the exact failing TypeScript step is re-derived
- [x] #2 TypeScript conformance passes with nanoid v6 without weakening strict decoding, generation, or release policy
- [x] #3 All required protocol checks pass at the final pull-request head
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 65 completion: PR #27 was refreshed from stale start head 84486e4517dc370350b01ff5215b22deb95467a3 to current-base final head 0ffbb728ee74ea2d2ee0e6276ebcfc81a194ba34. The prior TypeScript conformance failure did not reproduce on that fresh base; no compatibility code or contract weakening was required. Local pnpm check:node passed, final pull-request CI run 32752638507 passed every protocol job, and the PR merged as 5b5a1abde106a3dc234d57aa7c2ee8f12b8f64a4. Root then ran literal pnpm check on the combined final protocol main and it exited 0, including 211 TypeScript tests and 136 Swift tests. The local Node 26.7.0 runtime emitted the repository engine warning because the manifest asks for Node 24, but the check itself passed; hosted CI is the supported-runtime witness. No docs/ or release/ file changed for BMP-0016, so the conditional release:prepare DoD is not applicable and remains unchecked.
<!-- SECTION:NOTES:END -->
