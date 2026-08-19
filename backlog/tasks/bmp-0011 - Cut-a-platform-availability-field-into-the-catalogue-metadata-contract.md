---
id: BMP-0011
title: Cut a platform availability field into the catalogue metadata contract
status: Done
assignee: []
created_date: '2026-08-17 09:15'
updated_date: '2026-08-19 02:59'
labels:
  - v2
milestone: m-0
dependencies: []
type: feature
ordinal: 11000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Phase 2 of the v2 Linux programme (BMC-0044). Implements the protocol half of D12; the control-plane half is tracked separately.

## The problem

A single catalogue namespace cannot distinguish **"policy refuses this"** from **"this cannot exist here"**. Without that distinction, Linux devices show non-compliant for macOS-only packages they could never install.

## How availability is actually derivable — measured 2026-08-17

Homebrew serves a **platform-filtered** API feed (`packages.x86_64_linux.jws.json`, bottle tag `x86_64_linux`), and bottle-tag presence is the discriminator. Same formulae, two platforms:

| Formula | Linux feed | macOS feed |
|---|---|---|
| `wget` | `x86_64_linux` | `arm64_tahoe` |
| `ffmpeg` | `x86_64_linux` | — |
| `mas` | *(no tags)* | `arm64_tahoe` |
| `dockutil` | *(no tags)* | `arm64_tahoe` |

**The signal is a heuristic and the contract must say so.** Bottle-absence means "no prebuilt binary for this platform", NOT "cannot install": `brew install mas --dry-run` on Linux still reports `Would install` — it would attempt a source build and fail. `requirements` is `[]` even for `mas` and `cocoapods`, so it is not the signal. Presence in the feed is not the signal either — `mas` is in the Linux feed.

**Casks are the one hard signal.** Metadata is queryable on Linux (`brew info --json=v2 --cask firefox` succeeds) but install refuses outright with `This cask requires macOS`.

## Fits an existing boundary

`HomebrewInventoryCollector` already runs `.formulaMetadata(catalogueFormulaIdentities)` — `brew info --json=v2 --formula <ids>` — and `HomebrewInventorySourceV2.decodeCatalogueMetadata` already projects it into `HomebrewInventoryCatalogueMetadataEntryV2`. **Availability can ride that existing projection as one added field: no new brew command, no new privilege path.**
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A batch document in docs/ is written and frozen first, and states explicitly that bottle-absence means no prebuilt binary rather than cannot-install
- [x] #2 The availability field is added to the existing catalogue metadata record and is expressed per platform and architecture, not as a single boolean
- [x] #3 The field distinguishes at least: available with a bottle, no bottle for this platform, and hard-refused (casks off macOS)
- [x] #4 Conformance vectors are built from real captured feed output for both a Linux and a macOS platform tag, including the mas and wget cases above
- [x] #5 No new Homebrew command is introduced; the value is projected from the existing formulaMetadata boundary
- [x] #6 Both consumers are repinned and green, and the report states which contracts are proven read versus only proven compiled
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 46 landed the protocol half in batched revision 1b8999d. Real captured Linux/macOS feed custody, mas/wget vectors, per-platform/per-architecture states, schema/generator checks, pnpm check and release preparation passed; exact-head protocol CI run 32191031759 succeeded. The macOS WIP derives the field through the existing formulaMetadata command and focused tests passed, but it is coupled to the security-blocked BMP-0009 repin and was not committed. AC #5 and #6 remain unchecked. Concrete resume boundary: resolve BMP-0009's authority BLOCK, land the counted consumers, prove no new Homebrew command in committed product code, and obtain exact-head CI plus read-versus-compile evidence.

2026-08-19 (assistant, wave 47 preflight): the endpoint work this task's remaining criteria depend on is now owned by macos-agent task BMA-0038, 'Implement authority-grade macOS enrolment binding for the immutable platform and prefix contract'. Until 2026-08-19 that work existed only as prose in these implementation notes and NO task owned it, so three parked protocol items plus BMA-0032 and both consumer repins were queued behind untracked work. Backlog.md cannot encode a cross-repository dependency, so the edge is recorded here rather than in the dependencies field.

Wave 47 landed BMA-0032 using the existing formulaMetadata collection boundary; no additional Homebrew command or privilege path was introduced. Both consumers repinned to 1b8999d and exact-head CI is green: macos-agent eb5ef50a91ab8a1df9b99de4c576aa202fad6614 run 32206136059; control-plane 7ead1ca3a9792327a255cd535d125f71b5195587 run 32209576686. Availability is runtime-read and projected on macOS; control-plane support at this cut is strict-decoder/fixture and compile proven, not yet baseline/disagreement materialisation.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Wave 47 completed the existing-command macOS projection and both consumer repins for the availability contract. macOS reads the field at runtime; the control plane compiles and strictly decodes fixtures, while BMC-0044.04 remains the separate control-plane materialisation slice.
<!-- SECTION:FINAL_SUMMARY:END -->
