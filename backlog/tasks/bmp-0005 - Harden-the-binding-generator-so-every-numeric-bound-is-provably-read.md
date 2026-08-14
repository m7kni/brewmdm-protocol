---
id: BMP-0005
title: Harden the binding generator so every numeric bound is provably read
status: Done
assignee: []
created_date: '2026-08-14 15:43'
labels:
  - historical
dependencies: []
ordinal: 5000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
**What was built:** A sustained hardening pass on the binding generator's test suite, closing five separate false-pass traps where a mutation or output-check test looked like it proved a numeric bound or vocabulary term was correctly propagated into generated TypeScript/Swift/Go bindings, but actually did not.

**Trap closed (#7):** prior report-limit tests checked relationships and generated values but never proved that mutating each individual bound in `schema/report-limits.v1.json` changes all three emitted bindings (TypeScript `reportLimitsV1`, Swift `ReportLimitsV1`, Go `report.ReportV1`) — a no-op mutation could previously pass the suite silently. Closed by extending the existing generic numeric-source mutation table in `typescript/test/generator.test.ts`. No limit value or generator behavior changed.

**Trap closed (#8):** `renderCatalogueBindings` was hardcoding `229` in the TypeScript entry/request validators and the Swift/Go identity helpers instead of reading the authoritative `packageIdentityUtf8Bytes` field from `command-limits.v1.json`. Fixed to read and interpolate that field into all three languages' validators. Because the catalogue schema fingerprint hashes the entire `command-limits.v1.json` object, a whole-output mutation test would have falsely passed even when no validator body actually changed — the fix required stripping fingerprint lines before comparison specifically to prevent this false pass. Generated artifacts stayed byte-identical only because the live value happens to equal the old hardcoded one. A second, unrelated trap surfaced mid-fix: the first full `pnpm check:node` run failed on a stale `release/v1.0.0/SHA256SUMS` after only the generator source changed — `release:prepare` had to be rerun even though no numeric value changed, because the release archive covers generated content. Evidence boundary: generator-contract proof only — does not prove live consumer divergence, deployment, or device behavior.

**Trap closed (#9):** existing operation generator tests compared whole outputs after unrelated schema mutations, so a transport-limit field could be dropped from a generated binding while only the fingerprint changed, and the old test would still look like it exercised the field. Closed by adding fingerprint-stripped, per-field mutation coverage for every numeric field of `operation-transport-limits.v1.json`. Method worth keeping: to prove the new test actually enforces the property, the generator was temporarily mutated to omit `retryMaximumSeconds` from all three constant emitters while leaving the original transport object in the source fingerprint; the focused test failed at the first fingerprint-stripped TypeScript equality assertion, confirming fingerprint-only drift cannot satisfy it. The mutant was then fully restored and `git diff` checked to contain only the test file.

**Fixed, not just tested (#12):** `renderHomebrewDependencyPlanBindings` previously accepted any string `domain`, any safe-integer protocol version, and arbitrary operation/package-kind arrays, emitting whatever the source document said directly into every consumer binding. Fixed so the generator requires the exact frozen contract and fails generation outright on any drift: domain `brewmdm.homebrew-dependency-plan` in both sources; protocol versions v1 source `1`, v2 source `2`; operations required in order and exactly once (`install`, `upgrade`, `uninstall`); package kinds required in order and exactly once (`formula`, `cask`); `formatVersion` remains `1` in both source documents; no compatibility aliases or reordered forms permitted. Decision (with reason): the existing consumer builders already correctly authorized only what was generated, so the fix targeted the generator's input validation instead of adding consumer-side fallbacks — added, removed, reordered or duplicated vocabulary must fail generation outright, not silently become generated authority. Negative result / scope boundary: extra unrelated keys are deliberately not rejected by this slice. Files: `typescript/scripts/generate-homebrew-dependency-plan.mts` and one focused generator test under `typescript/test/`.

**Trap closed (#17):** closed a named "Wave 31 false-pass evidence gap" — the pre-existing test (`typescript/test/generator.test.ts:941-948`) invoked `generate.mts --check` only against already-current output. A mutant that made `--check` silently follow the write-and-repair path instead of failing still exited 0 against the current tree, so the old test proved nothing about check-mode's actual rejection behavior (the real check-mode branch is at `typescript/scripts/generate.mts:2357-2546`). Fixed by adding a regression that appends stale bytes to checked-in TypeScript output, runs the real generator with `--check`, asserts nonzero exit plus a stale-output diagnostic, and proves the file remains byte-identical to the deliberately-stale bytes before restoring the original in a `finally` block. Negative result: the issue's Evidence section named an identical clean-only test-coverage gap in five other generator scripts — `sync-operation-schema-limits.mjs:39-44`, `generate-policy-secrets.mts:186-207`, `generate-policy-application-acknowledgement.mts:66-75`, `generate-tap-operation.mts:47-55`, `scripts/generate-device-inventory.mjs:84-90` — but the closing comment describes fixing only the TypeScript `generate.mts` output path; whether the five sibling scripts received equivalent stale-rejection coverage is **not confirmed**. Trap for the archive itself: this issue's acceptance checklist in the body is entirely unchecked (`- [ ]` throughout), unlike other issues in this batch where completed items are checked — the only evidence of completion is the closing comment's prose. Checklist state is not reliable evidence in this archive; the comment text is. Scope: test coverage only — authorizes no schema, vector, binding, contract, or limits change; no consumer repin follows since no generated binding changed.

SHA anchors: #7 `4ad27ddf487f637df048481ed035ff027ad45035`; #8 `326c8752cee23641957e34ae6c41c695cab992d0`; #9 `1b94edf4474903687e010eb50b1776c7c2dbc9b3`; #12 `75a455ff7bfcf04f309150a411772bc219852a92`; #17 short-SHA `95af1c8` (full SHA not stated in the closing comment).

Condensed from GitHub issues #7, #8, #9, #12, #17; originals at docs/history/issues/0007.md, docs/history/issues/0008.md, docs/history/issues/0009.md, docs/history/issues/0012.md, docs/history/issues/0017.md.
<!-- SECTION:DESCRIPTION:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Closed five false-pass traps in the binding generator's test suite (report limits, catalogue identity bound, operation transport limits, dependency-plan vocabulary, --check stale-rejection) and fixed the one real generator bug found along the way (hardcoded catalogue identity bound). From issues #7, #8, #9, #12, #17.
<!-- SECTION:FINAL_SUMMARY:END -->
