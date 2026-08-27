---
id: BMP-0020
title: Cut upgrade-safety policy and deferral state protocol
status: Done
assignee:
  - '@codex'
created_date: '2026-08-25 23:09'
updated_date: '2026-08-27 11:07'
labels:
  - policy
  - protocol
dependencies: []
documentation:
  - >-
    https://github.com/m7kni/brewmdm-control-plane/blob/main/docs/design/upgrade-safety-policy-and-deferral-contract.md
priority: high
type: feature
ordinal: 20000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Wave 70 cut. Freeze the batch document first. Add optional closed effective-policy upgradeSafety with device-local quiet hours and sorted per-package blocking behavior, bundle-identifier blockers and absolute deadlineAt; add upgrade-safety-deferral.v1 status/receipt state union and limits; generate strict Swift, Go and TypeScript types, transition tables and vectors. Deadlines are server-anchored and never slide on policy resign, detector uncertainty fails closed before the deadline, deadline-forced uses the ordinary containment gate, process kills and new privilege paths are forbidden. BMC-0097 version ceilings require a separate signed-policy delta and are deliberately not folded into this seam.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The batch freezes exact policy fields, state transitions, deadline/quiet-hour semantics, report privacy and all generated limit keys
- [x] #2 Strict schemas and generated types make impossible transitions, unknown enum cases, replay mismatch, duplicate ordering and over-bound ingress unrepresentable or refused
- [x] #3 Consumer tests prove absolute deadlines survive policy resign and restart, detector failure is fail-closed, and only ordinary operation results claim mutation success
- [x] #4 Status reports counts and policy-authored identifiers only, never PIDs, process paths, arguments, windows, users or output
- [x] #5 No process-kill or new privilege authority exists, and future MDM delivery cannot bypass the detector or containment gate
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Wave 71 Lane K: resolve every wave-70 BLOCK finding in the exact upgrade-safety design, obtain a fresh independent verdict, and only on ALLOW cut one revision with generated bindings and consumer repins in the frozen dependency order.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 69 review correction: signed entries carry stable upgradeRequirementId and targetVersion; deadline anchors survive target changes. detection-unavailable remains fail-closed after deadline. Status is an immutable sequence-chained event with persistent deadlineDisposition. Transport is POST /agent/v1/upgrade-safety/status under the existing device session with eventId idempotency and closed replay/gap behavior. DST boundaries and numeric limits are concrete in the design.

Wave 70 independent SECURITY/REVIEW verdict — 2026-08-27

VERDICT: BLOCK. The exact revised upgrade-safety packet remains unsafe to cut. Findings: contradictory recovered-deadline disposition; incomplete cancellation/supersession edges; mutation result not bound to ordinary operation authority; incomplete bounded replay/digest semantics; and unfrozen nullability, sequence, and exhaustion behavior. Full evidence: `/private/tmp/wave70-upgrade-review.txt`. D4 disposition: excluded from the consolidated revision; no schema, generated binding, or pin change. Resume only after repairing every finding and obtaining a fresh independent ALLOW.

Wave 71 completion — 2026-08-27

Fresh independent SECURITY/REVIEW verdict: ALLOW for design snapshot SHA-256 db350715a9abb2d0b79d249bac310d8f576c39e3e717c32fd7a27fa3fef53563. Cut commit 11ca2d8c9252a1fa377504d18c7eb718a8307efc. Exact-head CI run 33064125094 succeeded on attempt 1.

Verification: pnpm check passed locally (schema 70/70, TypeScript 217/217, Swift XCTest 141/141, Swift Testing 14/14, generated/package/release/licence/secrets checks); go test ./... passed from go/; pnpm release:prepare completed with release checks green. Cross-language vectors and strict decoders cover policy canonicalization, transition/state bounds, sequence/replay/digest refusal, null required arrays, deadline disposition persistence, fail-closed detection and ordinary-operation mutation-result authority. Status/report vectors contain only bounded counts and policy-authored identifiers. The reviewed design forbids process-kill/new privilege authority and keeps future MDM delivery behind the same detector and containment gate.

Consumer boundary: the cut and repins prove compilation/conformance only. Existing v2 production emits no upgradeSafety member; BMC-0095 and BMA-0059 remain parked for capability-gated implementation and live behavior.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Cut the independently ALLOWed upgrade-safety policy and deferral-state seam at 11ca2d8c9252a1fa377504d18c7eb718a8307efc, regenerated strict Go/Swift/TypeScript bindings and vectors, and published exact replay/state/privacy bounds. Verified with the full local protocol gate and exact-head CI 33064125094 (attempt 1). Production readers, emission, deployment and live endpoint behavior are intentionally deferred to BMC-0095/BMA-0059.
<!-- SECTION:FINAL_SUMMARY:END -->
