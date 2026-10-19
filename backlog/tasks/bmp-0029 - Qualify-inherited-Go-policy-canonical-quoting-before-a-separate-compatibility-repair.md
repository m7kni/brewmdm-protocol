---
id: BMP-0029
title: >-
  Qualify inherited Go policy canonical quoting before a separate compatibility
  repair
status: To Do
assignee: []
created_date: '2026-10-19 10:15'
updated_date: '2026-10-19 16:07'
labels: []
dependencies: []
references:
  - >-
    /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop188/VERSION-GO-CODEC-REVIEW/return.md
priority: high
type: bug
ordinal: 33000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Strict-v4 peer review reproduced invalid or noncanonical JSON when unchanged legacy canonicalUpgradeSafety reaches quoteJSON/strconv.Quote for schema-valid targetVersion text. U+0001 becomes a Go x escape, U+000B a Go v escape, and U+0085 is unnecessarily escaped relative to ordinary JSON/RFC8785. V4 is being repaired in its own new rendering seam; v2/v3 helpers and accepted bytes are frozen for the current cut. Legacy public API impact must be reproduced separately rather than inferred solely from the v4 diagnostic. Do not silently expand the version-ceiling cut or rewrite immutable fixtures.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Reproduce the exact legacy v2 and v3 public surfaces on schema-valid target text and compare independent canonical JSON bytes for control, C1, Unicode separator, HTML-sensitive and escaped literal cases.
- [ ] #2 Document existing accepted-byte and cross-language implications and choose a separately approved compatibility repair; no legacy helper or accepted-set rewrite is smuggled into v4-only work.
- [ ] #3 Any later authorised repair has independent canonical/preimage expectations, real crypto/interoperability and regression review without weakening maximum-version grammar or rewriting historical evidence.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Rob authorised loop188 closeout on 2026-10-19 after safe drain. All source lanes/watchers terminal and wakes cancelled; preserve unlanded candidates. No new acceptance/AC/TaskDone from component reviews. Resume under a new explicit scope from /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop188/LANES.md and final closeout; do not restart old pending operations or reset convergence history. Separate inherited legacy Go quoting follow-up remains outside the current v4/candidate cut; no legacy compatibility repair grant or source change. Preserve actual reproduction/accepted-byte analysis requirement.
<!-- SECTION:NOTES:END -->
