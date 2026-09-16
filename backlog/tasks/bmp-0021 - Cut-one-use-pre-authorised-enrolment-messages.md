---
id: BMP-0021
title: Cut one-use pre-authorised enrolment messages
status: Parked
assignee: []
created_date: '2026-08-25 23:09'
updated_date: '2026-09-16 00:05'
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

Rob, 2026-09-15 (wave 118 review): the six unresolved wire decisions from the wave 118 Q7 packet are now FROZEN. D1 prepare: new enrollment-v2 branches preauthorized-prepare-initiation and preauthorized-prepare-created, route POST /agent/v1/enrollment/preauthorized/prepare, HTTP 201 first commit, 200 byte-equivalent equal replay, 403 opaque refusal, 400 malformed, signed-envelope domain brewmdm.pre-authorisation-prepare.v1, serializerVersion 1. D2 reconciliation: branches preauthorized-reconciliation-request and preauthorized-reconciliation-disposition, route POST /agent/v1/enrollment/preauthorized/reconcile, body-bound requestNonce for correlation, HTTP 200 carries the disposition for every authenticated answer, 403 only on signature failure, 400 malformed. D3: disposition gains a fourth value terminal-without-binding, and Owner repair continuation is an optional closed object named repair holding repairLinkId and successorAuthorizationId, permitted only alongside terminal-consumed. D4: new schema id urn:brewmdm:protocol:device-enrollment-approval:v1 with a oneOf of two closed objects keyed on approvalSource, interactive keeping the approver identity and pre-authorised carrying a required authorizationUseId with no approver and no secret-derived value. D5 limits keys in device-authentication-limits.v2.json: maximumPreauthorizationMintBatch 500, preauthorizationLifetimeSeconds 86400, maximumPreauthorizationUses 1, preauthorizationReservationLifetimeSeconds 300. D6: the server persistence schema and audit vocabulary for prepare outcomes, reservations, reconciliation, repair links and tombstones are explicitly OUT of this task and belong to BMC-0117 AC3 and AC4 implementation, which owns its own schema fragment, migration and audit-name registration. A cut still needs a narrowly scoped addendum carrying these six and a fresh independent adversarial SECURITY ALLOW before any schema or generated binding changes.

Wave 119 Lane A produced addendum SHA-256 07eadfc7915f0cf762aef7a5e8c6d4f54d17b30b004de6655288b22026644d7a at /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/wave119-lane-a-bmp0021-addendum.md. Root read the complete 249-line artifact and independently rederived its repin counts: control-plane 3 pseudo-version-only and 15 full-revision occurrences, agent-core 15 protocol occurrences, macos-agent 42 protocol and 27 agent-core occurrences. D1 through D6 are recorded exactly, decoder sites are named, and no protocol or repository byte changed. The addendum cannot define complete closed wire objects without four additional shared-contract decisions: D1 exact members and signed framing including the created response; D2 coordinate/proposal/nonce/signature and authenticated response representation; D3 endpoint cleanup and interactive-fallback authority for terminal-without-binding; D4 interactive approver member/type and version-member shape. Per the wave stop rule these were not invented. SECURITY and protocol cut did not run; all acceptance criteria stay unchecked. Exact resume: Rob freezes those four wire decisions, the addendum is amended on a fresh bounded Lane A attempt, then independent SECURITY reviews its exact SHA-256 before any cut.

Wave 120 Lane A stopped at the required route-evidence gate. The requested Codex DESIGN+INTEGRATION route was Sol/high with self-contained context, but the one bounded runtime metadata check exposed no model or reasoning effort, so active route remained unknown. No wave120 proposal packet or SECURITY verdict exists, no protocol/source/pin changed, and AC1-AC6 remain unchecked. Read-only handoff evidence preserved the accepted wave118 packet and wave119 addendum hashes, mapped the strict Go/Swift/TypeScript decoders and the protocol-to-agent-core-to-products repin order, and supplied provisional complete member/framing options plus the unresolved D3 endpoint effect. Resume on a runtime that can prove Sol/high, create the exact proposal packet, then obtain independent SECURITY review before any cut.

Rob decision 2026-09-15 after wave120 closeout: terminal-without-binding preserves revoked-only endpoint cleanup. It does not gain revoked-equivalent cleanup authority and does not widen interactive-fallback authority. This resolves the D3 owner choice only. A route-proven complete wire packet and independent adversarial SECURITY ALLOW remain mandatory before any schema, generated binding, consumer pin or implementation change. No AC changes are authorised by this decision.

Wave121 preparation correction, 2026-09-15: Rob explicitly grants authenticated terminal-without-binding the same cleanup and interactive-fallback authority as revoked, superseding the opposite decision in 2122f0c. Extend only that authenticated terminal-without-use effect, retaining durable disposition before cleanup, descriptor safety, crash recovery and unchanged proof/placement authority. Complete D1-D6 member/framing proposal, then independent SECURITY before any cut. Child session 01a0a612-7269-7e52-964c-c7e332dd97f5 has session_meta agent_path /root/wave120_a and its own 17:17:03.922Z turn_context is Sol/high. The route-unknown park was an evidence lookup failure; no A packet exists nonetheless. Resolve child identities by parent_thread_id plus agent_path, never an inherited environment ID. All ACs remain unchecked; no schema, generated binding or pin changed.

Wave121 bounded design/review, 2026-09-15: complete wire proposal codex/wave121-a-wire-proposal.md SHA-256 619e70cf29c716f74f99e0d92827a0835ef39e8071f0d3ca8d75cd1242445c71 covers D1-D6 and Rob's latest authenticated terminal-without-binding revoked-equivalent cleanup/fallback choice. Independent codex/wave121-a-security.md SHA-256 e0a7ef75cc0ce4ccf3e8288b8be5bfd41bf705edca250145b8bf318788bf6ce8 returned final BLOCK after one correction and two reviews. F1 closed recovery continuations and F3 prelookup request classification were repaired; response signatures/helper verification substantially repaired. Remaining blocker: successor signing-key activation can strand unresolved helpers that trust only predecessor epoch; package staging alone does not prove installation or authenticated recovery. Also reconcile contradictory 18/19 response-frame count and nonce-dependent signature bytes against the claimed semantic replay equality. Both review attempts are consumed. Exact resume is a fresh authorized design correction freezing an all-obligations-installed/epoch-selection and recovery gate, consistent frame/equality contract, then fresh adversarial SECURITY ALLOW on exact hash before protocol cut. Dedicated pre-enrollment response verification key is proposed but unprovisioned/uninstalled; schema, generated binding, consumer pins, implementation and live state did not change. AC1-AC6 remain unchecked. Earlier wave120 route-unknown park was parent-context metadata lookup error: child-specific Sol/high route is now proven; it did not produce a wave120 A packet.

Wave122 owner decision, Rob 2026-09-15: freeze authenticated per-coordinate response-signing epoch selection. The device request declares the response-signing epoch or epochs trusted by its helper; the server answers with a signature verifiable by that helper; unauthenticated downgrade is forbidden; predecessor private signing authority remains available while any unresolved obligation references it and retires only after an explicit authorised no-obligations condition. Alternatives 1, an activation barrier, and 3, a pre-enrolment trust-repair path, are rejected for this design and must not be re-litigated. One corrected packet plus a fresh independent SECURITY review, with at most one changed-packet re-review, is authorised. No protocol cut or acceptance criterion is authorised by this decision.

Wave122 bounded design/review, 2026-09-16: corrected wire proposal `codex/wave122-a-wire-proposal.md` SHA-256 `bec61fc7583184409d7ca7cda57ab94031f8a41b902d67a998dfa4637201c61d` implemented Robs frozen authenticated per-coordinate epoch selection and predecessor-retention decision. Independent adversarial review `codex/wave122-a-security.md` SHA-256 `08ccbe42c8cae5edca29a987d46c087b0c884a33e2227f8ca607e6ab7e3b6878` returned SECURITY BLOCK: zero server epoch references cannot exclude an intact offline helper-local pre-outcome obligation after first-request loss or transaction rollback, so authorised predecessor retirement can strand required recovery. The one-packet budget is exhausted; no correction, protocol source, generated binding, consumer pin, cut, or AC change is authorised. Exact resume: freeze a retirement predicate that accounts for offline helper-local pre-outcome obligations, produce a fresh packet under new authority, then obtain a fresh independent SECURITY ALLOW.
<!-- SECTION:NOTES:END -->
