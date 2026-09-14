---
id: BMP-0021
title: Cut one-use pre-authorised enrolment messages
status: Parked
assignee: []
created_date: '2026-08-25 23:09'
updated_date: '2026-09-14 23:16'
labels:
  - enrollment
  - security
  - protocol
dependencies: []
documentation:
  - >-
    https://github.com/m7kni/brewmdm-control-plane/blob/main/docs/design/pre-authorised-enrolment-trust-boundary.md
priority: high
type: feature
ordinal: 21000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Wave 70 cut after SECURITY ALLOW. Extend device-enrollment v2 with closed preauthorizedClaimInitiation, preauthorizedClaimCreated and preauthorizedClaimStatus branches; retain the existing claim-consumption challenge and enrollment completion unchanged; add one-use credential, batch, expiry and reservation bounds to device-authentication-limits.v2; generate strict Swift, Go and TypeScript discriminated types and race/replay vectors. The server stores only a keyed digest, reserves to the exact device key, consumes atomically only after key-possession proof, returns a generic public refusal while recording distinct audit reasons, and never restores a consumed use. Endpoint material is one-request volatile state with no logs or durable product record. Future MDM is delivery only and cannot approve a claim or skip either proof.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 An adversarial SECURITY ALLOW covers theft, replay, concurrent consumption, revocation, audit atomicity, oracle resistance, endpoint residue and unchanged proof authority
- [ ] #2 The three new enrollment v2 branches are exact closed objects and existing claim-consumption and completion proof fields remain byte-for-byte unchanged
- [ ] #3 Limits freeze 32 credential bytes, one maximum use, bounded batch/lifetime/reservation values and all existing ingress and challenge bounds remain enforced
- [ ] #4 Real service/repository and production endpoint transport tests prove one serializable winner, equal replay, unequal refusal, revoke-versus-proof and no success before durable audit
- [ ] #5 All three generated languages reject noncanonical, wrong-length, unknown-member, wrong-branch and proof/route/body-digest mismatches
- [ ] #6 Future MDM attachment delivers the same one-use secret only and cannot mint device authority or widen placement
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 69 review correction: enrollment v2 adds preauthorizedClaimInitiation, preauthorizedClaimCreated and preauthorizedClaimRefused, not a claim-status object. Proof reuses device-authentication v2 proof-submission on the existing completion route; manual strict decoders are in scope. Add device-enrollment-approval.v1 public provenance and source-aware server authority. Reservation and proof are separate short transactions serialized with revoke; placement is server-owned; daemon handoff and phase-specific uncertainty are exact in the design.

Wave 70 independent SECURITY/REVIEW verdict — 2026-08-27

VERDICT: BLOCK. The exact revised pre-authorised-enrolment packet remains unsafe to cut. Findings: replay fingerprint omits claim-secret equality; placement authority does not match current group semantics; incomplete reservation/expiry transitions; impossible local expiry classification from the secret-only file; and contradictory future-MDM payload authority. Full evidence: `/private/tmp/wave70-preauth-review.txt`. D4 disposition: excluded from the consolidated revision; no schema, generated binding, or pin change. Resume only after repairing every finding and obtaining a fresh independent ALLOW.

Wave 103 accepted doc-0003 G4 obligation: before any protocol cut, redesign explicit enrollment prepare, dispatch, commit, replay, and abort transitions with exact claim-secret equality, placement authority, reservation and expiry rules, server-authoritative refusal, restart replay, and principal ownership for every durable record. Obtain fresh independent ALLOW. No implementation is commissioned in this wave.

Wave 118 Q7 packet codex/wave118-q7-bmp0021-packet.md SHA-256 07f5e58aba8ffa517afeacb81490171307932f9dbc1fd8fd7bf0a02fdf790b49 freezes the settled three enrollment-v2 claim branches, semantic transition algebra, endpoint/server authority split, numeric bounds and current immutable repin inventory. It stops before a cut because the accepted sources do not settle prepare and reconciliation routes, envelopes, response/status shapes, repair continuation, approval-provenance schema member names, limits keys or persistence/audit representation. No schema, generated binding, consumer, pin, source or deployment changed; no criterion is checked. Resume with a design-only addendum for those six public trust-boundary decisions and an independent adversarial SECURITY ALLOW before any protocol-cut lane.
<!-- SECTION:NOTES:END -->
