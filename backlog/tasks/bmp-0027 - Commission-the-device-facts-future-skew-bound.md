---
id: BMP-0027
title: Commission the device-facts future-skew bound
status: In Progress
assignee: []
created_date: '2026-10-12 18:23'
labels: []
dependencies: []
references:
  - docs/protocol-batch-2026-10-12-device-facts-future-skew.md
type: feature
ordinal: 27000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The control plane accepts a device-facts report whose collectedAt is far in the future, and that report then pins the per-device head: every later legitimate report looks older and cannot displace it (control-plane BMC-0258). The owner decided the server refuses a report whose collectedAt exceeds its accept time by more than a protocol-owned bound of 300 seconds. Every numeric bound lives in a limits file, so the bound is cut here first and the control plane reads it from the generated bindings with no fallback literal. No past-age bound and no agent behaviour change are part of this cut; the macOS agent repin is a separate follow-up.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 schema/device-facts-limits.v1.json carries maximumFutureSkewSeconds = 300 and the batch document docs/protocol-batch-2026-10-12-device-facts-future-skew.md records the bound, its rationale and its exclusions
- [ ] #2 Generated Go, Swift and TypeScript bindings expose the bound, and a test in each language asserts the generated value equals the limits file
- [ ] #3 Release artifacts are regenerated with just release-prepare, just check passes, and protocol CI is green on the pushed revision
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
