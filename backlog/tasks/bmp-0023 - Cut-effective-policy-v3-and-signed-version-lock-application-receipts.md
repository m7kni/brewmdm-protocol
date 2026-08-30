---
id: BMP-0023
title: Cut effective-policy v3 and signed version-lock application receipts
status: Done
assignee:
  - '@codex'
created_date: '2026-08-29 22:49'
updated_date: '2026-08-30 00:13'
labels: []
dependencies: []
priority: high
type: feature
ordinal: 23000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Freeze the protocol-only visibility contract required by BMC-0141: effective-policy v3 with an optional closed advisory version-lock assignment, strict formula-version manifests, and device-identity-signed application receipts. Preserve v2 byte/API behavior and exclude artifact closure, bottle custody, enforcement, persistence, routes, consumer implementation, releases and deployment.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Effective-policy v3 carries an optional closed advisory versionLockAssignment requiring capability version-locking-visibility/v1, while v2 consumers reject the v3 outer contract.
- [x] #2 A strict canonical visibility manifest binds source digest, snapshot, exact formula/dependency/bottle coordinates and excludes artifact closure and bottle bytes.
- [x] #3 A closed application receipt binds endpoint and enrolled-key identity, effective revision, manifest digest and terminal outcome under p256-sha256-p1363 with byte-exact signed framing.
- [x] #4 Go, Swift and TypeScript bindings plus shared valid/invalid vectors prove strict decoding, canonicalization, signature coverage and unsupported-consumer refusal.
- [x] #5 The protocol release archive is regenerated and the full local gate passes.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 just check
- [x] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Freeze the batch document and portable bounds.
2. Add v3, manifest and receipt schemas plus shared vectors.
3. Generate bindings and implement strict codecs/canonical signed bytes in Go, Swift and TypeScript.
4. Add conformance and cross-language tests, regenerate release artifacts, and run the full gate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Final verification on 2026-08-30: just release-prepare passed after the released inputs were regenerated. The full just check gate then passed: 73 schema tests, 143 XCTest cases plus 16 Swift Testing cases, race-enabled Go packages including go/versionlock, 224 TypeScript tests, generated-output checks, package and release checks, licence checks, secrets checks, and catalogue availability checks. Final diff review found a remaining acceptance boundary: the Go, Swift, and TypeScript effective-policy v3 decoders enforce the v3 revision, capability, and assignment seam, but do not yet recreate the complete v2 payload, canonical-digest, signed-envelope, and signature-shape validation contract; the Go and Swift v3 paths also need the full strict outer transport treatment. Manifest and receipt codecs are strict. Do not mark acceptance #4 or the task complete until that cross-language v3 validation gap is resolved or explicitly parked by the wave owner.

The final validation pass resolved the earlier effective-policy v3 gap. All three v3 implementations now inherit the complete v2 payload and envelope constraints, validate the v3 canonical payload digest and length, reject unknown members and noncanonical numeric tokens, bind protocol version 3 in the signed envelope, and expose v3 signature verification. Focused Go, Swift, and TypeScript tests passed before the release artifacts were regenerated and the final full gate passed.

Correction note: the earlier paragraph beginning Final verification on 2026-08-30 and describing an unresolved effective-policy v3 validation gap is superseded by the immediately following paragraph beginning The final validation pass. That following paragraph records the resolved validation state; the earlier paragraph remains only as historical context.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Protocol-only BMC-0141 delivery is complete: effective-policy v3 with optional capability-gated advisory version-lock assignment; closed canonical visibility manifests; enrolled P-256 device-identity-signed application receipts; strict Go, Swift, and TypeScript codecs, canonicalization, framing, signature verification, and shared vectors; regenerated package and release artifacts. just release-prepare and the final just check both passed. No consumer, database, deployment, tag, or production-release work was performed.
<!-- SECTION:FINAL_SUMMARY:END -->
