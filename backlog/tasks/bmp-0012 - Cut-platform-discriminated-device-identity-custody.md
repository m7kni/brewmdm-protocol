---
id: BMP-0012
title: Cut platform-discriminated device identity custody
status: Parked
assignee:
  - '@codex'
created_date: '2026-08-18 21:10'
updated_date: '2026-09-09 17:33'
labels:
  - v2
  - security
milestone: m-0
dependencies: []
type: feature
ordinal: 12000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The current device-enrollment-record:v1 custody constant is macOS-specific: system-keychain-root-helper/v1. BMP-0009 can carry a signed platform/prefix proposal without changing custody, but a Linux enrollment cannot truthfully inherit that constant. Define the separate immutable platform-discriminated custody authority after macos-agent BMA-0034 establishes the supported distro matrix and before any Linux completion is accepted. This task is not commissioned for a protocol cut in Wave 46.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A batch document is frozen before schema changes and names the exact platform/custody vocabulary and hash or version consequences
- [ ] #2 macOS retains system-keychain-root-helper/v1 and Linux uses a separately reviewed truthful custody variant derived from the BMA-0034 distro matrix rather than macOS field analogy
- [ ] #3 Claim, proposal, commitment, receipt, replay and managed-endpoint persistence require exact platform/custody equality before mutation
- [ ] #4 Linux enrollment completion remains refused until the reviewed Linux custody variant exists; no migration or default manufactures custody for existing rows
- [ ] #5 Both consumers are repinned and green, with read-versus-compile evidence stated explicitly
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
- [x] #3 pnpm check
- [x] #4 pnpm release:prepare
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Wave 56 conditional document-only slice: feed the combined BMP-0010/BMP-0012 batch document with a separately reviewed truthful Linux custody variant derived from the completed D4 matrix, while preserving macOS system-keychain-root-helper/v1. Cut no schema, bindings or consumer pin.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 46 discovered this missing authority during BMP-0009 adversarial review. Backlog.md cannot encode a cross-repository dependency, so BMA-0034 is named in the description and this note rather than in dependencies. Concrete resume boundary: complete BMA-0034, design the Linux key-custody implementation from the supported distro matrix, obtain a fresh security PASS, then authorize a dedicated protocol cut. Until it lands, BMP-0009 challenge/completion must refuse platform=linux before enrollment mutation.

2026-08-19 (assistant, wave 47 preflight): the Definition of Done is DUPLICATED - items #3 and #4 repeat #1 (pnpm check) and #2 (pnpm release:prepare) exactly. Satisfying #1 and #2 satisfies #3 and #4; do not treat the pair as two separate gates or run the release preparation twice.

WAVE 56 DOCUMENT-FIRST PARK. The combined batch document preserves macOS system-keychain-root-helper/v1 and freezes the complete future equality, commitment, receipt, replay, persistence, consumer and exclusion obligations, but it does not manufacture a Linux custody identifier. BMA-0034 proved only probe/toolchain portability; the reserved Linux agent has no key implementation. pnpm release:prepare and pnpm check passed after the document; no schema, binding, generator, vector, consumer pin or wire file changed. Resume only after an implemented reboot-persistent Linux P-256 custody path is proven on supported host/full-VM D4 cells, passes the named filesystem/replacement/privilege adversarial cases, and receives a fresh SECURITY PASS with a reviewed identifier; BMP-0010's host security collector evidence must also exist before the paired cut.

WAVE 57 HOST/FULL-VM CELL SPECIFICATION CREATED. macOS-agent docs/linux-device-security-and-custody-cell-specification.md defines the same eight native non-container cells and the required reboot-persistent P-256 custody properties, storage/replacement/peer-authentication/privilege/secret-exposure adversarial evidence, per-cell bundle layout and all-eight-cells weakest-cell rule. It assigns no Linux custody identifier: only implemented evidence plus a fresh SECURITY PASS may name one. Documentation-only: no provisioning, schema, binding, generated output, test, CodeRabbit or consumer pin changed. Resume after the custody implementation passes every cell and adversarial case and receives fresh SECURITY PASS; then the paired protocol batch may proceed.

Wave 103 programme decision, Rob 2026-09-09: this work is not a v1 security completion gate. It remains Parked under the v2-linux programme until a reboot-persistent Linux custody implementation passes the native host or full-VM matrix and receives a fresh independent ALLOW. No protocol cut is commissioned in this wave.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Wave 56 completed and gated the document-first assessment, then parked because no truthful Linux custody identifier exists. Resume at the implemented eight-cell host/full-VM custody path and fresh SECURITY PASS; do not copy the macOS identifier or infer custody from the compatibility matrix.
<!-- SECTION:FINAL_SUMMARY:END -->
