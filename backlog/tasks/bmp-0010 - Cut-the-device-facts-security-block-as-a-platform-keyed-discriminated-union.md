---
id: BMP-0010
title: Cut the device-facts security block as a platform-keyed discriminated union
status: To Do
assignee: []
created_date: '2026-08-17 09:15'
updated_date: '2026-08-18 23:03'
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
- [ ] #1 A batch document in docs/ is written and frozen first, naming every record, the platform enum, and what is deliberately NOT in the batch
- [ ] #2 operatingSystem.name is a closed enum and the strict decoders reject an out-of-vocabulary platform rather than defaulting it
- [ ] #3 The security block is a discriminated union: a macOS-only field cannot be expressed on a Linux device record, proven by a decoder test rather than by inspection
- [ ] #4 The Linux security variant is designed from what is actually collectable on the D4 distro matrix, not by analogy to the macOS field names
- [ ] #5 Every consumer of device facts is enumerated with an explicit disposition, and each one switches on platform rather than reading a field that may not apply
- [ ] #6 Both consumers are repinned and green, and the report states which contracts are proven read versus only proven compiled
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 46 unattended dependency decision 2(b): do not cut this contract. BMA-0034 is now Parked after partial live matrix evidence; it established RHEL 10.2/glibc 2.39 as the candidate floor and that current CI forces arm64, but native RHEL/Fedora Swift builds and the eight-cell two-architecture execution remain unproven. This task is blocked on BMA-0034's completed matrix and on the Linux identity-custody design tracked by BMP-0012. Resume only after those produce real collectability evidence; do not design the Linux security variant by analogy.
<!-- SECTION:NOTES:END -->
