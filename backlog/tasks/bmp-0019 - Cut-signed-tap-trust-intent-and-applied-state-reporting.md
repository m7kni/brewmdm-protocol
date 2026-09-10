---
id: BMP-0019
title: Cut signed tap-trust intent and applied-state reporting
status: Parked
assignee: []
created_date: '2026-08-25 23:09'
updated_date: '2026-09-09 17:33'
labels:
  - policy
  - security
  - protocol
dependencies: []
documentation:
  - >-
    https://github.com/m7kni/brewmdm-macos-agent/blob/main/docs/tap-trust-policy-and-endpoint-contract.md
priority: high
type: feature
ordinal: 19000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Wave 70 cut. Freeze the batch document first. Keep allowedTaps unchanged; add optional closed effective-policy tapTrust with generation and sorted tap entries carrying closed allowed-policy or delivered-brewfile provenance; add tap-trust.v1 application report and tap-trust-limits.v1; generate strict Swift, Go and TypeScript types and vectors. Preserve external trust entries, make empty present intent revoke every BrewMDM-owned entry, report ownership/conflict/bypass honestly, follow last-known-good policy, and keep the BMA-0047 final-spawn authority unchanged. A future MDM source is a new reviewed closed provenance case, not a second trust store.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The frozen batch names the exact effective-policy tapTrust fields, application report fields, closed states/outcomes, ownership rules and numeric-limit keys
- [ ] #2 Strict schemas and all three generated languages reject unknown, duplicate, unsorted, over-bound and digest-mismatched intent/report values
- [ ] #3 Consumer tests prove empty authoritative state revokes BrewMDM-owned trust, external entries are preserved/reported, and fetch/decode/store failures never widen trust
- [ ] #4 The endpoint report is bounded and contains no user identity, home path, trust-store bytes, remote credential, command line or process telemetry
- [ ] #5 BMA-0047 authority and receipt tests remain green and future MDM attachment is limited to a separately reviewed provenance case
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 pnpm check
- [ ] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 69 review correction: each signed trust entry binds canonical identity, exact canonical public HTTPS remote and public-https-no-credential mode. Revocation journals and restores subordinate formula/cask/command trust entries removed by the supported untrust command before publishing convergence. The report is managed-entry-only with exact digest preimage and concrete bounds; production restart witnesses cover every journal/command/readback boundary.

Wave 70 independent SECURITY/REVIEW verdict — 2026-08-27

VERDICT: BLOCK. The exact revised tap-trust packet remains unsafe to cut. Findings include a separable final-spawn trust precheck, unenforced child write denial, unsafe omission/decommission semantics, incomplete shadow-conflict subject rules, incomplete row/state legality and aggregation, and unfrozen bounds. Full evidence: `/private/tmp/wave70-tap-review.txt`. D4 disposition: excluded from the consolidated revision; no schema, generated binding, or pin change. Resume only after the paper contract closes every finding and receives a fresh independent ALLOW.

Wave 103 accepted doc-0003 G2 obligation: before any protocol cut, produce one consolidated managed-store trust contract with exact numeric limits, a legal state table, collision and omission rules, custody, serialization, strict report legality, and all consumer dispositions. Preserve the service-owned managed-home boundary and obtain a fresh independent ALLOW. No implementation is commissioned in this wave.
<!-- SECTION:NOTES:END -->
