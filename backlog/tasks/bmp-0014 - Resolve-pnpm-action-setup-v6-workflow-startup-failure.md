---
id: BMP-0014
title: Resolve pnpm action setup v6 workflow startup failure
status: Done
assignee: []
created_date: '2026-08-24 09:34'
updated_date: '2026-08-24 17:55'
labels: []
dependencies: []
references:
  - 'https://github.com/m7kni/brewmdm-protocol/pull/22'
  - 'https://github.com/m7kni/brewmdm-protocol/actions/runs/32712247854'
priority: medium
type: bug
ordinal: 14000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
After a clean rebase, the pnpm action setup v6 update triggered CI run 32712247854, which failed before any job started because of a workflow file issue. Determine the action or workflow compatibility problem and retain the CI gate.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The protocol CI workflow starts successfully with the intended pnpm action setup version
- [ ] #2 All required protocol checks pass for pull request 22 or its successor
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 64 attempted the intended pnpm/action-setup v6.0.10 pin in all workflow uses. Exact-head run 32730758113 failed at workflow startup with no jobs. The pin was reverted to known-working v6.0.9; successor head 82c5e22702f95cf72d5963c47d52c81766d51843 passed run 32731111532. Resume when the intended v6.0.10 action revision can start a real protocol workflow; do not treat the v6.0.9 restoration as satisfying AC1 or AC2.

## Root-cause correction, 2026-08-24 post-wave-64 verification

**Wave 64's stated root cause is NOT established, and the pin it blames is correct.** The park
boundary "resumes when v6.0.10 can start a real workflow" rests on a premise that does not survive
checking. Verified live against the GitHub API:

1. **The pin is right.** `v6.0.10` is an ANNOTATED tag: the ref resolves to tag object
   `ff378ebe6b225b0680b81c1ad4498ae0d1d3a5e3`, which dereferences to commit
   `0977fd99725f1db4007ccb2928dbb4e90d06cc86` — exactly what Renovate pinned. A ref-vs-commit
   comparison that skips the dereference step reports a false mismatch here.
2. **The action's interface did not change.** `compare/v6.0.9...v6.0.10` touches only
   `README.md`, `.github/workflows/pr-check.yaml`, `src/cache-restore/run.ts`,
   `dist/index.js` and two bootstrap lockfiles. **`action.yml` is not in the diff at all.**
3. **The failing commit changed nothing structural.** `8b84d503` edits `.github/workflows/ci.yml`
   in exactly six places, each an identical one-line pin bump. No key, job, input or YAML shape moved.
4. **All three SHAs resolve to a valid action.** `00833080` (v6.0.9, current main), `0ebf4713`
   (PR 19) and `0977fd99` (v6.0.10, PR 22) each serve an `action.yml` of 1329 bytes.
5. **Timing is not the cause.** v6.0.10 was tagged 2026-08-03T12:04:11Z, three weeks before the
   2026-08-24 run, so the ref was long resolvable.

A `startup_failure` with zero jobs is raised at workflow-parse/setup time, before any action is
fetched or executed. Since the YAML did not change shape and every referenced action resolves, a
pnpm-version incompatibility cannot be the mechanism. The remaining candidate is a transient
GitHub-side setup failure, which would mean the pin simply needs re-triggering.

**Do not re-derive the above.** Next step is the cheap decisive test, not more analysis: re-trigger
CI on the v6.0.10 pin — close/reopen PR 22 or push the pin to a scratch branch — and read the
result. Green means this was transient and PRs 19 and 22 merge as normal. A second identical
`startup_failure` makes it reproducible, and only then is it worth requesting the raw setup log
(the run's log was already unavailable: `gh run view --log` returns `log not found` for
32730758113, which is normal for startup_failure).

Note PR 19 pins `0ebf4713` and labels it v6.0.9 while main pins `00833080` for the same version,
so PR 19 is a digest re-pin rather than a version bump. Whatever the outcome, reconcile which SHA
v6.0.9 is meant to be.

WAVE 65 DECISIVE RETRY, 2026-08-24. PR 22 was closed and reopened once without changing head 9e64ff3489e1d8106049fca827ca1001f01ae1f1. Exact-head pull_request run 32751351730 immediately repeated startup_failure with zero jobs; gh run view --log returns log not found. Prior exact-head run 32731799981 has the same zero-job startup_failure. This makes the failure reproducible. PRs 19 and 22 remain open, blocked and unmerged; protocol main remains 0e120ea33b10a2463b9e71f47d56ca320d83ba6a. v6.0.9 is reconciled: 008330803749db0355799c700092d9a85fd074e9 is the signed annotated tag object, dereferencing to intended commit 0ebf47130e4866e96fce0953f49152a61190b271. AC1/AC2 remain unproven because no workflow job starts. Concrete resume boundary: obtain GitHub Actions raw setup diagnostics for run 32751351730; do not rerun unchanged heads again and do not merge merely to shorten the queue. No cancelled runs occurred.

## ROOT CAUSE FOUND, 2026-08-24 post-wave-65 verification

**This is not a pnpm problem and never was. The repository's GitHub Actions allow-list denies the
action by policy, and a policy denial is raised before job creation — which is exactly why the run
shows `startup_failure`, zero jobs and no logs.**

`brewmdm-protocol` has `allowed_actions: "selected"` with `sha_pinning_required: true`, and
its `patterns_allowed` list pins one exact SHA:

    pnpm/action-setup@008330803749db0355799c700092d9a85fd074e9
    tailscale/github-action@780049a30b6ff5c378a9e7b389d15ece7a204888
    rknightion/.github/.github/actions/broker-token@*
    peter-evans/repository-dispatch@28959ce8df70de7be546dd1250a005dd32156697

Read live with `gh api repos/m7kni/brewmdm-protocol/actions/permissions/selected-actions`.

The evidence lines up exactly, and explains the detail that made the earlier theories fail:

| Pin | Object type | In allow-list | Result |
|---|---|---|---|
| `00833080` (main) | **annotated tag object** for v6.0.9, dereferences to commit `0ebf4713` | yes, exact match | works |
| `0ebf4713` (PR 19) | the **commit** that same tag points to | no | `startup_failure`, 0 jobs |
| `0977fd99` (PR 22) | the **commit** v6.0.10 points to | no | `startup_failure`, 0 jobs |

`action.yml` is **byte-identical at all three** (sha256 `7903b0a83562cd93…`, 1329 bytes), which is
why no version-level explanation could ever fit. The only variable is allow-list membership. Note the
working pin is a tag object rather than a commit — a detail that reads like a mismatch and is not one.

**The structural trap, which is the part worth keeping:** Renovate can open a pull request but cannot
edit repository settings. So **every** future bump of an exact-pinned action in this repo fails this
same silent way until the allow-list entry is updated in the same change. Nothing in the PR, the diff
or the logs says so.

**Same trap is armed in `brewmdm-macos-agent`** — also `selected` + `sha_pinning_required`, with
exact pins on `tailscale/github-action@780049a3` and
`peter-evans/repository-dispatch@28959ce8`. A Renovate bump of either will fail identically. The
other six BrewMDM repos are `allowed_actions: "all"` and are unaffected.

**Do not spend another rerun.** The fix is an allow-list change, and which shape it takes is Rob's
call — recorded as D2 in the wave 65 read-out. No repository setting was changed while establishing
this.

## RESOLVED, 2026-08-24 post-wave-65

Fix applied and proven. The repository allow-list entry became `pnpm/action-setup@*`;
`sha_pinning_required` remains **true**, so workflows must still pin a SHA — what was dropped is the
'must be this one exact SHA' constraint, not SHA pinning itself. `brewmdm-macos-agent` received the
same treatment for `tailscale/github-action@*` and `peter-evans/repository-dispatch@*`, which had
the identical trap armed but not yet triggered.

Proof, on the unchanged head `9e64ff3489e1d8106049fca827ca1001f01ae1f1` — the same commit that had
already produced `startup_failure` twice:

- run `32758956328`: **success, 10 of 10 jobs**, against `32751351730` and `32731799981` which
  each produced 0 jobs and no logs on that same head.
- PR 22 merged; main now pins `0977fd99 # v6.0.10`.
- PR 19 closed as superseded — it re-pins v6.0.9, so post-merge it would be a downgrade.

The reproduction was the diagnosis: one variable changed, nothing else, and 0 jobs became 10.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Wave 65 reproduced the zero-job startup failure on unchanged PR 22 head with run 32751351730. PRs 19/22 remain open and unmerged; resume at GitHub raw setup diagnostics. v6.0.9 tag-object versus commit identity is reconciled.
<!-- SECTION:FINAL_SUMMARY:END -->
