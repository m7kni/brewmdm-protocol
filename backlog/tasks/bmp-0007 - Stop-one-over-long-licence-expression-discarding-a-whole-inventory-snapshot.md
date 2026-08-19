---
id: BMP-0007
title: Stop one over-long licence expression discarding a whole inventory snapshot
status: Done
assignee: []
created_date: '2026-08-17 09:14'
updated_date: '2026-08-19 02:59'
labels:
  - v2
  - bug
milestone: m-0
dependencies: []
type: bug
ordinal: 7000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Live defect on macOS today, independent of Linux. **Phase 0 — prerequisite for the v2 Linux programme (BMC-0044) but must land regardless.**

## Measured 2026-08-17

`protocol-limits.v1.json` sets `licenseExpressionUtf8Bytes: 255`. The `krb5` formula declares a 340-byte SPDX expression:

```
BSD-2-Clause AND BSD-2-Clause-first-lines AND BSD-3-Clause AND BSD-4-Clause AND
Brian-Gladman-2-Clause AND CMU-Mach-nodoc AND FSFULLRWD AND HPND AND HPND-export2-US AND
HPND-export-US AND HPND-export-US-acknowledgement AND HPND-export-US-modify AND ISC AND MIT
AND MIT-CMU AND OLDAP-2.8 AND OpenVision AND (BSD-2-Clause OR GPL-2.0-or-later)
```

Verified 340 bytes on **both** platforms — measured through the operator local `brew` on macOS and through Homebrew 6.0.18 on Linux. This is not a Linux-only condition.

## Why it is severe

`HomebrewInventorySourceV2.decodeAndProject` throws, and `HomebrewInventoryCollector.collect` maps any projection failure to `.invalidInventorySource` and rethrows. **There is no per-record skip, so a single over-long licence anywhere in the list discards the entire snapshot** and the endpoint reports no inventory at all. It fails silently, which is worse than failing loudly.

`krb5` is a common transitive dependency — it arrived unrequested on the test box via `curl` and `openldap`, so any macOS endpoint with either is affected.

The masked error is `.invalidProjectedContent`; the underlying conformance error is `Homebrew inventory limit-exceeded at formulae.13.license`, only visible by unwrapping.

## Settled approach (D11, Rob 2026-08-17)

Keep a bound as a DoS guard, but make failure per-record: **drop the offending field and flag the record**, never fail the batch. Raising the bound alone was rejected because it guesses at a ceiling, the next long expression reproduces the outage, and it leaves the fail-whole-batch behaviour — the actual bug — intact.

This is a protocol change, so the batch document in `docs/` comes first per the repo cut order, and both consumers need repinning. The macos-agent collector side is tracked separately.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A batch document in docs/ is written and frozen before any schema file changes, stating the exact records, bounds and hash-revision consequences
- [x] #2 An inventory batch containing one over-length licence expression still projects successfully, with that one record flagged rather than the batch rejected
- [x] #3 The per-record truncation signal is on the wire and is a required part of the contract, not an optional field consumers may ignore
- [x] #4 The bound remains enforced and its value lives only in a *-limits.v1.json file; a test asserts the limits value is what all three languages actually apply
- [x] #5 A conformance vector built from the real krb5 340-byte expression is committed and passes
- [x] #6 Both consumers are repinned and green, and the report states which contracts are proven read versus only proven compiled
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 45 compared this task with BMA-0032 before implementation. They are the same live defect split at the protocol producer/conformance boundary and the macOS consumer boundary: BMP-0007 defines the required on-wire per-record truncation signal and real 340-byte krb5 vector; BMA-0032 consumes that signal, preserves genuine batch failures, and exposes diagnostics. Neither can close the other alone.

Wave 45 authorises protocol cuts only for Tier 2 Cut 3, while BMP-0007 AC #1-#6 explicitly require a new batch document, schema/generated artifacts, both consumer repins, and green CI. That is a direct goal/task contradiction. Unattended decision: PARK before schema or batch-document changes; do not invent a consumer-only skip because it would not put the required signal on the wire and would weaken strict conformance. Concrete resume boundary: authorise one dedicated BMP-0007 protocol cut in a later wave, freeze its batch document, implement the bounded per-record signal and real vector, then repin both consumers and immediately complete BMA-0032 against that exact revision.

Wave 46 landed the protocol half in batched revision 1b8999d. The docs-first contract, required per-record truncation signal, retained bound, real krb5 340-byte vector, generation, pnpm check and release preparation all passed. Exact-head protocol CI run 32191031759 succeeded. The consumer repin and BMA-0032 implementation remain uncommitted: macos-agent's combined WIP received a security BLOCK C0/H2/M1 because BMP-0009 enrollment authority is incomplete. Concrete resume boundary: complete and security-review the canonical proposal/topology/binding implementation, then land the counted macOS repin with BMA-0032 and the control-plane repin; require exact-head CI in both consumers and record read-versus-compile evidence. AC #6 remains unchecked.

2026-08-19 (assistant, wave 47 preflight): the endpoint work this task's remaining criteria depend on is now owned by macos-agent task BMA-0038, 'Implement authority-grade macOS enrolment binding for the immutable platform and prefix contract'. Until 2026-08-19 that work existed only as prose in these implementation notes and NO task owned it, so three parked protocol items plus BMA-0032 and both consumer repins were queued behind untracked work. Backlog.md cannot encode a cross-repository dependency, so the edge is recorded here rather than in the dependencies field.

Wave 47 landed both consumer repins to protocol 1b8999d and exact-head CI is green: macos-agent eb5ef50a91ab8a1df9b99de4c576aa202fad6614 in run 32206136059 and control-plane 7ead1ca3a9792327a255cd535d125f71b5195587 in run 32209576686. The macOS BMA-0032 collector reads and projects the required licenseTruncated field from the real krb5 fixture; the control-plane consumer is compile and strict-decoder/fixture proven for this contract.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The protocol contract landed in 1b8999df67e7f45f3a2b829b042a6509a9a9949d; Wave 47 completed the macOS producer/reader and both counted consumer repins. Exact-head CI succeeded in both consumers. The manual release-package workflow remains unproven because its required signing/release inputs were not invented.
<!-- SECTION:FINAL_SUMMARY:END -->
