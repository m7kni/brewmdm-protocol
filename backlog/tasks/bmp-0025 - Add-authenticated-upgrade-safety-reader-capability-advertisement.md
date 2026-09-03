---
id: BMP-0025
title: Add authenticated upgrade-safety reader capability advertisement
status: In Progress
assignee:
  - '@codex'
created_date: '2026-09-03 13:02'
labels:
  - authentication
  - policy
  - protocol
dependencies: []
priority: high
type: feature
ordinal: 25000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Extend the existing device-session proof ceremony with an explicit upgrade-safety reader capability. New agents advertise the exact capability through bytes bound by the challenge body digest; old agents omit the field and remain authenticated but are treated as incapable. This is the protocol prerequisite for BMC-0095 and BMA-0059 and must not infer support from version, compiled revision, tolerant decoding, route existence, or another capability.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The exact capability string is upgrade-safety-reader/v1 and a missing advertisement is canonically treated as an empty capability set
- [ ] #2 The capability advertisement is authenticated by the existing device-session proof body digest, and a submission that differs from the challenged candidate is refused
- [ ] #3 Strict schema, Go, Swift and TypeScript decoders and cross-language vectors enforce the closed, sorted, unique capability list and reject unknown or malformed entries
- [ ] #4 Control-plane and macOS consumers are repinned to the contract-bearing revision, with agent-core repinned and released first in the frozen dependency order
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Freeze a batch document defining optional readerCapabilities on the authentication challenge candidate and proof submission, with missing meaning empty and the exact upgrade-safety-reader/v1 value.
2. Update the device-authentication schema, bounds, strict Go/Swift/TypeScript implementations and vectors; prove challenge/submission digest agreement and refusal on mismatch.
3. Run release preparation, the full protocol gate and CodeRabbit review, then commit and push the immutable protocol revision.
4. Cascade through agent-core, control-plane and macOS agent in the frozen pin order, proving read contracts separately from compile-only pins.
<!-- SECTION:PLAN:END -->
