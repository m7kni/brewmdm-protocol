---
id: BMP-0010
title: Cut the device-facts security block as a platform-keyed discriminated union
status: Parked
assignee:
  - '@codex'
created_date: '2026-08-17 09:15'
updated_date: '2026-09-09 17:33'
labels:
  - v2
milestone: m-0
dependencies:
  - BMP-0012
type: feature
ordinal: 10000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Phase 2 of the v2 Linux programme (BMC-0044). Implements D10. **This is the largest single protocol change in the programme and warrants its own batch document.**

## Current shape, read from source 2026-08-17

`device-facts.v1.schema.json` pins `operatingSystem.name` to a `const` of `macOS`, and models `security` entirely as macOS concepts:

- `systemIntegrityProtectionEnabled`
- `fileVaultEnabled`
- `gatekeeperEnabled`
- `firewallEnabled`
- `secureBoot`
- `xprotectVersion`

None of these exist on Linux, and the nearest equivalents do not map one-to-one — SELinux/AppArmor is not Gatekeeper, LUKS is not FileVault, and UEFI Secure Boot is only loosely `secureBoot`.

`hardware` (`modelIdentifier`, `chip`, `serialNumber`, `architecture`) and `runtime` (`uptimeSeconds`, `lastBootAt`, `locale`, `timeZone`) are macOS-flavoured but broadly portable and are not the hard part.

## What is cut

Widen `operatingSystem.name` from a `const` to a closed enum, and replace the flat `security` object with a discriminated union keyed on platform, so each platform states only facts that are meaningful for it.

## Why not a nullable superset

Rejected at D10. A single nullable superset is the smaller delta and keeps existing consumers compiling, but **null becomes ambiguous between not-applicable, not-collected and not-enabled — and that ambiguity in a *security* field is exactly how a device reads as compliant when it is not.** That is a compliance-correctness defect, not a modelling preference.

## Correction: device facts DO exist

**An earlier version of both `control-plane/AGENTS.md` and the wave operating model doc stated "No device facts exist". That was WRONG and is corrected as of 2026-08-17.** `db/schema/102_device_facts.sql` defines `device_fact_observations` and `device_fact_heads`, `internal/devicefacts/service.go` implements the service, and it is consumed by `internal/groups/dynamic.go`, `internal/ownerread/service.go` and `internal/export/export.go`. The stale line referred to `db/schema/81_device_metadata.sql`, which is custodian assignments and operator notes only — a different thing. A lane planning off the old wording would budget for building something already built.

Facts are stored as `jsonb`, so there are no per-platform columns to migrate on the control-plane side.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A batch document in docs/ is written and frozen first, naming every record, the platform enum, and what is deliberately NOT in the batch
- [ ] #2 operatingSystem.name is a closed enum and the strict decoders reject an out-of-vocabulary platform rather than defaulting it
- [ ] #3 The security block is a discriminated union: a macOS-only field cannot be expressed on a Linux device record, proven by a decoder test rather than by inspection
- [ ] #4 The Linux security variant is designed from what is actually collectable on the D4 distro matrix, not by analogy to the macOS field names
- [ ] #5 Every consumer of device facts is enumerated with an explicit disposition, and each one switches on platform rather than reading a field that may not apply
- [ ] #6 Both consumers are repinned and green, and the report states which contracts are proven read versus only proven compiled
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Wave 56 conditional document-only slice: after BMA-0034 AC1 closes, freeze one combined BMP-0010/BMP-0012 batch document naming every planned record, closed platform and custody vocabularies, D4-derived Linux security/custody collectability, hash/version consequences and exclusions. Cut nothing; run pnpm release:prepare and docs-relevant checks only.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 46 unattended dependency decision 2(b): do not cut this contract. BMA-0034 is now Parked after partial live matrix evidence; it established RHEL 10.2/glibc 2.39 as the candidate floor and that current CI forces arm64, but native RHEL/Fedora Swift builds and the eight-cell two-architecture execution remain unproven. This task is blocked on BMA-0034's completed matrix and on the Linux identity-custody design tracked by BMP-0012. Resume only after those produce real collectability evidence; do not design the Linux security variant by analogy.

Wave 47 checked both conditional-cut gates in goal section 8.2. Tier 1 repins landed green in both consumers, but BMA-0034 did not produce the required exact native eight-cell matrix: exact RHEL 10.2 remained unavailable, arm64 evidence came from local OrbStack containers, and the x86 UBI 10.2 emulation failed its x86-64-v3 requirement. BMP-0012 therefore also lacks a truthful Linux custody design derived from complete native evidence. The batch was not cut and no protocol bytes changed. Resume only after BMA-0034 produces actual binaries executed across the exact supported cells with host rungs named and BMP-0012 freezes a reviewed custody variant; then batch BMP-0010 and BMP-0012 into one revision and repin each consumer once.

Cross-repository dependency reconciliation: control-plane BMC-0044.03 is the consumer implementation blocked on this platform-keyed device-facts union. Backlog cannot encode the cross-board edge; BMC-0044.03 records the reciprocal note.

WAVE 56 DOCUMENT-FIRST PARK. docs/protocol-batch-2026-08-21-linux-device-security-and-custody.md freezes every planned record, the closed macos|linux platform enum, the exact existing macOS security/custody shapes, all consumer dispositions, hash/vector consequences and exclusions. It deliberately does not invent a Linux security vocabulary from BMA-0034's container compatibility proof. pnpm release:prepare and pnpm check passed after the document; no schema, binding, generator, vector, consumer pin or wire file changed. Resume only after an eight-cell host/full-VM Linux security collector assessment freezes exact uniformly truthful fields and closed values, and BMP-0012's separately reviewed Linux custody implementation also exists; then supersede the document before the first schema edit.

WAVE 57 HOST/FULL-VM CELL SPECIFICATION CREATED. macOS-agent docs/linux-device-security-and-custody-cell-specification.md defines the eight required Ubuntu 26.04, Debian 13, Rocky 10.x and Fedora 44 cells across native x86_64/aarch64, requires a dedicated host or full VM and mechanically rejects containers/emulation, names collector surface/read-authority/provenance evidence, and makes the Linux union the intersection of semantics truthful in every cell. It deliberately invents no Linux security field vocabulary. Documentation-only: no provisioning, protocol schema/binding/generated output, test, CodeRabbit or consumer pin changed. Resume after all eight evidence bundles exist and their weakest-cell intersection freezes exact fields/closed values; then supersede the batch document before schema edits.

Wave 103 programme decision, Rob 2026-09-09: this work is not a v1 security completion gate. It remains Parked under the v2-linux programme until native host or full-VM evidence supports the truthful Linux security union and the paired custody implementation receives fresh review. No protocol cut is commissioned in this wave.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Parked because the first Wave 47 conditional-cut gate failed: BMA-0034 did not produce the exact native eight-cell matrix, so the Linux security union cannot be designed from complete collectability evidence. Tier 1 repins were green, but both conditions were required.

Resume boundary made explicit (assistant, 2026-08-19): the park reason above says why but not what unblocks it. This task resumes when BMA-0034 has produced the exact native eight-cell glibc/toolchain matrix WITH the host rung named for each cell, because the union's collectability evidence is only as strong as the weakest cell and an emulated cell is not native proof. Nothing in this task can start earlier; there is no partial slice, since a union cut from incomplete evidence would have to be recut. BMP-0012 is gated the same way and the two were conditionally paired in the wave 47 contract.

Wave 56 completed and gated the required document-first slice, then parked the protocol cut truthfully. Resume at the host/full-VM Linux security collector assessment plus BMP-0012 custody SECURITY PASS; the existing container matrix is compatibility evidence, not host-security evidence.
<!-- SECTION:FINAL_SUMMARY:END -->
