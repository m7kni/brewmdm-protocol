---
id: BMP-0011
title: Cut a platform availability field into the catalogue metadata contract
status: To Do
assignee: []
created_date: '2026-08-17 09:15'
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
- [ ] #1 A batch document in docs/ is written and frozen first, and states explicitly that bottle-absence means no prebuilt binary rather than cannot-install
- [ ] #2 The availability field is added to the existing catalogue metadata record and is expressed per platform and architecture, not as a single boolean
- [ ] #3 The field distinguishes at least: available with a bottle, no bottle for this platform, and hard-refused (casks off macOS)
- [ ] #4 Conformance vectors are built from real captured feed output for both a Linux and a macOS platform tag, including the mas and wget cases above
- [ ] #5 No new Homebrew command is introduced; the value is projected from the existing formulaMetadata boundary
- [ ] #6 Both consumers are repinned and green, and the report states which contracts are proven read versus only proven compiled
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
