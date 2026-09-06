---
id: BMP-0025
title: Add authenticated upgrade-safety reader capability advertisement
status: Done
assignee:
  - '@codex'
created_date: '2026-09-03 13:02'
updated_date: '2026-09-03 22:18'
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
- [x] #2 The capability advertisement is authenticated by the existing device-session proof body digest, and a submission that differs from the challenged candidate is refused
- [x] #3 Strict schema, Go, Swift and TypeScript decoders and cross-language vectors enforce the closed, sorted, unique capability list and reject unknown or malformed entries
- [x] #4 Control-plane and macOS consumers are repinned to the contract-bearing revision, with agent-core repinned and released first in the frozen dependency order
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

Main-thread decision (2026-09-03, assistant). The wave 87 report asked Rob to "select the immutable agent-core release/version that will carry protocol 179ca16". That is not a Rob decision and the wave should not have parked on it.

The version is mechanical. docs/dependency-pinning.md in brewmdm-agent-core fixes the convention: an immutable vNN tag on the commit that carries the change, never on a seed or document-only commit. Published tags are v0.1.0 through v0.1.4; v0.1.4 is e034045, the current pin at protocol 16a4bfbc0e54d8081932a259bc69affa76dd8bc7. The next core coordinate is therefore v0.1.5 and no other value is available to choose. Note v0.1.0 remains superseded and unselectable (Rob, 2026-08-23).

The real constraint is ORDERING, not naming, and getting it wrong costs a wasted immutable release. Do NOT cut v0.1.5 against 179ca16 while AC2 is open. AC2 has to land the candidate-byte digest, pending challenge, proof and immutable session chain plus mismatch refusal; if any of that changes protocol bytes it produces a new protocol revision, and a v0.1.5 already cut against 179ca16 would be superseded before it had a consumer - exactly the v0.1.0 situation the pinning doc records. Land AC2 first, take the resulting protocol revision R, then run the frozen cascade once: repin agent-core to R, validate, tag v0.1.5, then repin macos-agent and control-plane to v0.1.5 with each product direct protocol pin equal to R.

If AC2 turns out to need no schema change, R is 179ca16 and the coordinate is still v0.1.5. Either way the wave cuts exactly one core release and needs nothing from Rob to do it.

Wave 88 AC2 landed in brewmdm-control-plane at 1a0adf2. The server hashes the exact raw candidate bytes, persists the decoded closed capability set on the pending challenge, creates the authenticated session from that locked database row, keeps the capability set immutable to brewmdm_app, and refuses changed-candidate proof while legacy omission succeeds with an empty set. Focused race tests and the complete control-plane just check passed; independent adversarial review ALLOW and CodeRabbit completed with zero findings across all 24 changed files. AC4 remains open until the ordered v0.1.5 agent-core and macOS-agent repin cascade lands.

Wave 88 AC4 completed in the frozen order. Control-plane 1a0adf2 selected protocol revision 179ca16 while landing AC2. Agent-core 3df9b81 then repinned to that revision, passed its complete repository gate, and was published once as immutable annotated tag v0.1.5. macOS-agent f35666a finally repinned both direct protocol and agent-core coordinates, advertised exactly upgrade-safety-reader/v1 through protocol canonical encoding, and passed the complete just check. Its exact production-cycle test proves the capability-bearing candidate bytes are the bytes hashed into and signed through the existing challenge envelope. CodeRabbit follow-up completed with zero findings after fixing the overlapping-challenge authority to decode the new strict candidate shape. Linux-agent remained untouched as required.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Completed the authenticated reader-capability contract and ordered consumer cascade. Protocol revision 179ca16 is trusted by control-plane 1a0adf2, embedded in agent-core v0.1.5 at 3df9b81, and advertised by macOS-agent f35666a. Full repository gates and completed zero-finding CodeRabbit reviews passed for the code-bearing product changes.
<!-- SECTION:FINAL_SUMMARY:END -->
