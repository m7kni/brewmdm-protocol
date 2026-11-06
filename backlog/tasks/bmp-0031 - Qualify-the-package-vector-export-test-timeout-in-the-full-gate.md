---
id: BMP-0031
title: Qualify the package vector export test timeout in the full gate
status: In Progress
assignee: []
created_date: '2026-11-06T02:35:00Z'
updated_date: '2026-11-06T18:42:00Z'
labels: []
dependencies: []
priority: medium
type: bug
ordinal: 37000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
At revision 00ab15feba45a19d0db06e90c150503fd0113ec4, the full just check on Linux with Node24.22.2 and pinned pnpm12.5.1 reached TypeScript conformance and failed test/generator.test.ts:1280, packages byte-identical vector copies behind explicit package exports, at its5000ms deadline (reported5567ms). Other552TypeScript tests and earlier Swift/Go legs passed. The reviewed candidate changed only the root CodeRabbit configuration deletion; generator code, fixtures and dependency locks were unchanged. Reproducibility and whether host contention or an excessive test workload caused this are unverified. Do not weaken the package-export assertion or mark the incomplete full gate passed.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Determine and record why the package vector export test exceeds its deadline in the complete suite using unchanged source and declared toolchain.
- [ ] #2 Retain byte-identical package-vector export coverage and demonstrate the complete declared just check passes on the repaired exact candidate.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Reproduce the full TypeScript suite timeout with the existing deadline, measure the vector comparison work, repair the proven cause without relaxing timeouts or coverage, then run the narrow proof and one complete gate. Keep wire schemas, generated bindings and consumers unchanged.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-11-06 serialized retry on unchanged base00ab15feba45a19d0db06e90c150503fd0113ec4 and candidate treeb4248c1320945eba747ca17776330f3527a5e25b, Node24.22.2/pnpm12.5.1: exact vector-export test alone passed (1selected,24filter-skipped); one full just check then reproduced its5000ms timeout at6108ms. Other552TypeScript tests passed; preceding Swift and Go legs passed. No assertions, deadlines, source, or concurrency settings changed. This rules out a one-off prior run as sufficient explanation but does not establish the root cause or a fix. Complete gate remains FAIL. Evidence: /Users/rob/.agents/codex/kodus-migration-20261105/inventory/config-retirement-preparation/linux-gate-evidence/protocol-retry/full.log and /Users/rob/.agents/codex/kodus-migration-20261105/inventory/config-retirement-preparation/linux-gate-evidence/protocol-retry/narrow.log.

Fresh unchanged full TypeScript suite reproduced the 5000 ms timeout with 552 tests passing. Per-vector instrumentation measured 67 buffer comparisons: 6775 ms in deep object equality versus 34.6 ms in file reads. The 871339-byte vector alone took 2986 ms to compare. Replacing deep Buffer traversal with native exact-length/byte equality preserves every vector and manifest assertion; all 553 TypeScript tests pass. Deliberately changing one byte and truncating the largest packaged vector each independently fail the same assertion. Instrumentation and mutations were restored; deadlines and concurrency are unchanged.
<!-- SECTION:NOTES:END -->
