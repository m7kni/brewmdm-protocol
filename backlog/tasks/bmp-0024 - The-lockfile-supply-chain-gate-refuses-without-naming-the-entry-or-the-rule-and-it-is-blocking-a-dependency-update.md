---
id: BMP-0024
title: >-
  The lockfile supply-chain gate refuses without naming the entry or the rule,
  and it is blocking a dependency update
status: Done
assignee:
  - '@codex'
created_date: '2026-08-30 08:02'
updated_date: '2026-09-14 23:06'
labels: []
dependencies: []
ordinal: 24000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found by the root thread 2026-08-30 while sweeping wave 80's undisclosed CI runs. Renovate PR #36 (tsx to v4.23.13, branch renovate/tsx-4.x, head 600160a) fails six of ten checks in run 33284870870. Every failing job dies the same way, in the setup recipe, immediately after pnpm resolves 65 packages:

  X Lockfile failed supply-chain policy check (140 entries in 1.6s)
  error: recipe 'setup' failed on line 9 with exit code 1

That is the entire diagnostic. It does not name which of the 140 entries failed, which rule it broke, or what an acceptable remediation would be, so the only way to act on it is to bisect the lockfile by hand.

The gate is doing something real - the four other open Renovate PRs (#32 rknightion/.github, #33 pnpm, #34 node, #35 biome) are all 10/10 green, so this is specific to what the tsx bump pulls in and not a broken check firing on everything. That makes the silence more expensive, not less: a genuine supply-chain signal that nobody can triage is indistinguishable from a flaky gate, and the likely outcome is that someone eventually overrides it.

Blast radius beyond this PR: the same gate runs on every push, so any future dependency change that trips it fails the whole board with no route to a diagnosis. Wave 80 did not disclose this run because it is on a Renovate branch rather than main, which is defensible - but it means a red check has been sitting unowned.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The check reports, for each rejected entry, the package name and version, the specific policy rule it violated, and the value that violated it - proven by a test that feeds it a known-bad lockfile and asserts on the message
- [x] #2 A non-zero exit distinguishes a policy rejection from a check-infrastructure failure, so a network or parse error cannot be read as a supply-chain verdict
- [x] #3 The specific reason tsx v4.23.13's lockfile is rejected is identified and recorded, and the PR is either merged, closed with the reason, or blocked with a named upstream issue
- [x] #4 The documented remediation path for a genuine rejection is written down where the failure message points, so the next person does not bisect a lockfile by hand
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 just check
- [x] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Wave 82 fallback: refresh or rerun Renovate PR 36 after the release-age window, record the current named policy result, and merge only if every required check is green; otherwise park with the named upstream issue.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 81 implemented structured dependency-install diagnostics at ee8c1bf. Known-bad lockfile coverage names tsx@4.23.13, the minimumReleaseAge rule, its 2026-08-30T00:44:58.000Z publication time and the evaluated cutoff; separate infrastructure failures state that no supply-chain verdict was made. docs/dependency-policy.md is the linked remediation path. Plain release preparation updated SHA256SUMS, and exact-head CI 33312657595 plus documentation sync 33312657603 succeeded. AC1, AC2 and AC4 are proven. AC3 remains open because Renovate PR 36 is still open: refresh or rerun it after the release-age window, then merge if the policy passes; if it still rejects, record the named upstream issue before closing. The diagnostic defect itself is fixed; the dependency-update disposition is parked at that live PR boundary.

Wave 82 fallback reran the six failed jobs in run 33284870870 attempt 2. All six again failed at install dependencies with a named policy verdict: tsx@4.23.13 was published at 2026-08-30T00:44:58Z and was still inside the 24-hour minimumReleaseAge cutoff at 2026-08-30T19:18Z. The release-age window had not actually elapsed, so PR 36 was not merged or closed. Resume after 2026-08-31T00:44:58Z, rerun the failed jobs, and merge only if every required check passes.

Wave 118 re-read exact run 33284870870 attempt 2 and confirmed tsx 4.23.13 was rejected by minimumReleaseAge: published 2026-08-30T00:44:58Z while the evaluated cutoff was 2026-08-29T19:18:50.595Z. This was a time-window policy verdict, not an integrity or upstream-package defect. Live GitHub readback proves PR 36 merged at head 600160a28b65bc1e6cd12a542bcc9e123dd43f26 on 2026-08-31T11:34:34Z; the open PR list is empty. Current main just setup exits 0 and accepts the landed lockfile. Evidence codex/wave118-q6-bmp0024.md SHA-256 e7e8b25cfff9279b1232aacfe5ba32eec5b39d6162ac101d3dd72d41ecedbb8c. No upstream issue is required.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The silent-gate repair already named the exact minimumReleaseAge rejection, and wave 118 proved its disposition: tsx 4.23.13 matured, PR 36 merged, and the current repository policy accepts the landed lockfile.
<!-- SECTION:FINAL_SUMMARY:END -->
