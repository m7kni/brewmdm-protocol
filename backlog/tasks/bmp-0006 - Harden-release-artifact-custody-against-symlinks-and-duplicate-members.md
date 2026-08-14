---
id: BMP-0006
title: Harden release-artifact custody against symlinks and duplicate members
status: Done
assignee: []
created_date: '2026-08-14 15:43'
labels:
  - historical
dependencies: []
ordinal: 6000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
**What was built:** two release-artifact-custody fixes closing bypasses where malicious or malformed archive inputs could be silently accepted into published release artifacts.

**Correction/trap (#10):** `buildReleaseArchive(root, relativePaths)` (`scripts/release-archive.mjs`) validated each selected input with `stat`, which follows symlinks — even though the recursive directory-walk guard used `Dirent.isSymbolicLink()` to reject symlinks found during enumeration. That recursive guard was therefore **not** the real protection: root allow-list entries and any direct supplied path bypassed it entirely. A reproduced `schema/linked.json` symlink pointing outside the release root was confirmed accepted pre-fix, with the external file's bytes archived. Fixed by switching the metadata read used for archive-input validation to `lstat` (does not follow the final pathname component), for both direct-input paths and root-allowlist collection. Standing constraint: the release archive must contain only regular files selected from the repository tree — never bytes reached through a symbolic link. Evidence boundary: source/test proof only, no published artifact, release dispatch, signing, consumer, host or live deployment behavior claimed.

**Trap (#11):** `validatePackageEntries` (`scripts/package-artifact.mjs`, invoked via `scripts/check-package-artifact.mjs`) normalized raw `tar -tzf` member names through `new Set(entries)` before comparison, so a package containing a duplicate expected-path member returned no findings. Duplicate tar members are ambiguous across extractors and were being silently collapsed by `Set` normalization instead of failing closed — treated as a genuine custody gap, not cosmetic. Fixed to detect and report duplicate member names before missing/unexpected comparison. Files: `scripts/package-artifact.mjs` and `scripts/package-artifact.test.mjs`. Evidence boundary: source/test package-artifact custody proof only; no published npm package, consumer, release dispatch or live deployment behavior claimed.

SHA anchors: #10 `c4dd1eddd348888a746d3922436fe958cdf54839`; #11 `d642f4d2157181c9b03f27de4405aa31d06d74ba`; both re-verified together at final combined gate protocol head `75a455ff7bfcf04f309150a411772bc219852a92`.

Condensed from GitHub issues #10, #11; originals at docs/history/issues/0010.md, docs/history/issues/0011.md.
<!-- SECTION:DESCRIPTION:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Fixed a symlink-follow bypass in the release archive builder (stat -> lstat) and a duplicate-tar-member blind spot in npm package artifact validation. From issues #10, #11.
<!-- SECTION:FINAL_SUMMARY:END -->
