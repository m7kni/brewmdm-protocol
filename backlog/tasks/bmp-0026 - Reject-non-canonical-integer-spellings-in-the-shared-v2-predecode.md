---
id: BMP-0026
title: Reject non-canonical integer spellings in the shared v2 predecode
status: To Do
assignee: []
created_date: '2026-09-16 18:29'
labels:
  - protocol
  - security
dependencies: []
ordinal: 26000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DeviceAuthenticationV2JSONPreflight accepts an exponent form and the integer helpers accept a floating spelling, so a non-canonical number reaches the decoder for every v2 message type other than the pre-authorised ones. Verified live during the wave124 cut: a proof-challenge carrying protocolVersion 2e0 is accepted by decodeAuthenticationTransport in Swift, and the TypeScript side has the same hole because JSON.parse discards the literal. The pre-authorised codecs are immune only because they enforce canonical numbers themselves. Fix it once in the shared predecode in all three languages, add corpus cases for the affected message types, and delete the sharedIngressGap constant in typescript/test/preauthorised-enrollment-v2.test.ts in the same change, since its assertion is loud in both directions.
<!-- SECTION:DESCRIPTION:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->
