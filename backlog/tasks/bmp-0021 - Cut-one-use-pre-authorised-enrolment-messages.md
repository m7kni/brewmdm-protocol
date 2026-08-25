---
id: BMP-0021
title: Cut one-use pre-authorised enrolment messages
status: To Do
assignee: []
created_date: '2026-08-25 23:09'
updated_date: '2026-08-25 23:18'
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
<!-- SECTION:NOTES:END -->
