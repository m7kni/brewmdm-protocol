---
id: BMP-0026
title: Reject non-canonical integer spellings in the shared v2 predecode
status: To Do
assignee: []
created_date: '2026-09-16 18:29'
updated_date: '2026-09-16 22:16'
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

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave125 preparation, 2026-09-16: the missing CodeRabbit evidence for the BMP-0021 cut was finally collected after fixing this repo`s .coderabbit.yaml (bare path_filters patterns are an include allowlist, so every real file was excluded and four bounded wave124 attempts all returned "All files are ignored"). The review of 72fb0fd9..81d0af0 completed with exactly two findings, both the same minor issue, and both are in scope for this task rather than BMP-0021: DeviceAuthenticationProtocolV2.decodeEnrollmentTransport (swift/Sources/BrewMDMProtocol/DeviceAuthenticationProtocolV2.swift:373-374) dispatches the seven pre-authorised message types straight to PreauthorisedEnrollmentProtocolV2.validateEnrollmentTransport without the raw-byte requireCanonicalNumbers predecode that PreauthorisedEnrollmentProtocolV2.decodeTransport runs first. Verified against source: the canonical guarantee therefore depends on which entry point the caller uses, and the same input maps to invalidTransport there instead of invalidJSON. It is not an acceptance hole for protocolVersion itself, because PreauthorisedEnrollmentProtocolV2.integer rejects objCType d and f, so an exponent form fails there anyway; the exposure is the numeric tokens the value-level validation does not read as integers. Fix it in the same change as the shared predecode and give the shared enrolment dispatch the same preflight.
<!-- SECTION:NOTES:END -->
