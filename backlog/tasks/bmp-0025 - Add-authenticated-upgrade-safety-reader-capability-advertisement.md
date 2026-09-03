---
id: BMP-0025
title: Add authenticated upgrade-safety reader capability advertisement
status: Parked
assignee:
  - '@codex'
created_date: '2026-09-03 13:02'
updated_date: '2026-09-03 14:12'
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
- [x] #1 The exact capability string is upgrade-safety-reader/v1 and a missing advertisement is canonically treated as an empty capability set
- [ ] #2 The capability advertisement is authenticated by the existing device-session proof body digest, and a submission that differs from the challenged candidate is refused
- [x] #3 Strict schema, Go, Swift and TypeScript decoders and cross-language vectors enforce the closed, sorted, unique capability list and reject unknown or malformed entries
- [ ] #4 Control-plane and macOS consumers are repinned to the contract-bearing revision, with agent-core repinned and released first in the frozen dependency order
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 just check
- [x] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Freeze a batch document defining optional readerCapabilities on the authentication challenge candidate and proof submission, with missing meaning empty and the exact upgrade-safety-reader/v1 value.
2. Update the device-authentication schema, bounds, strict Go/Swift/TypeScript implementations and vectors; prove challenge/submission digest agreement and refusal on mismatch.
3. Run release preparation, the full protocol gate and CodeRabbit review, then commit and push the immutable protocol revision.
4. Cascade through agent-core, control-plane and macOS agent in the frozen pin order, proving read contracts separately from compile-only pins.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 87 partial landing. The frozen paper contract is 6d8ba92216137c0354e64006081bfaa9585d7681. The contract-bearing source revision is 179ca164bf0d349014999d57ebfd9fa7d10f0d98: it adds the exact upgrade-safety-reader/v1 value, canonical missing-as-empty encoders, strict closed Go, Swift and TypeScript candidate decoders, the generated maximum, shared valid and invalid vectors, and the domain-separated capability-set digest reserved for reusable-bundle cache coordinates. Local just release-prepare and just check passed; CodeRabbit completed with zero findings; independent SECURITY ALLOW covered only AC1 and AC3 at staged diff SHA-256 53f849a76cc46b82cfe04f394d14e955e56f89f061d816137a8de5d704f916b5. Exact-head CI 33765191421 passed every job, including both Swift platforms and release archive. AC1 and AC3 close; both Definition of Done items are proven. AC2 remains open: no control-plane pending challenge stores the decoded set, no exact raw candidate SHA-256 is checked against the returned base64url bodyDigest before signing, no successful proof copies the set immutably onto a session, and no changed-candidate or changed-proof path is refused as an integrated ceremony. No server may trust the advertisement yet. AC4 remains open: agent-core was not repinned or released, neither product was repinned, and no agent advertises the value. No release or rollback-floor dispatch occurred. Resume by implementing and independently reviewing the exact raw candidate bodyDigest to pending-challenge to proof to immutable-session chain and mismatch refusal, then publish an owner-selected immutable agent-core version with its embedded protocol revision at 179ca164bf0d349014999d57ebfd9fa7d10f0d98 before repinning control-plane and macOS agent in that order. The protocol source slice is safe but deliberately inactive until those consumers land.
<!-- SECTION:NOTES:END -->
