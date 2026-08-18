---
id: BMP-0008
title: Make the BrewMDMProtocol Swift bindings build on Linux
status: Done
assignee:
  - '@codex'
created_date: '2026-08-17 09:14'
updated_date: '2026-08-18 22:47'
labels:
  - v2
milestone: m-0
dependencies: []
type: feature
ordinal: 8000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Phase 1 of the v2 Linux programme (BMC-0044). Ships value on macOS alone: it makes the shared contract layer Linux-buildable and lets CI prove it stays that way, before any Linux agent exists.

## Already proven, with the exact edits

A 2026-08-17 spike compiled this package natively on Linux (Swift 6.1 container, Ubuntu) and ran the unmodified `BrewMDMInventoryCore` projector against live Homebrew 6.0.18 output. It produced a conformant `HomebrewInventoryContentV2` and a stable content hash. Every build failure was mechanical and all were resolved. **This task is to do it properly, not to discover whether it is possible.**

Four things block the build:

**1. CryptoKit is Darwin-only — 10 files import it.** Add `swift-crypto` and a `#if canImport(CryptoKit) / #else import Crypto / #endif` shim. The package only uses `SHA256.hash` (19 sites), `P256.Signing.PublicKey` (9) and `P256.Signing.ECDSASignature` (7), all API-identical in swift-crypto.

**2. Six references are module-qualified as `CryptoKit.SHA256`, and that qualification is deliberate.** This package ships its *own* pure-Swift `SHA256` in `swift/Sources/BrewMDMProtocol/SHA256.swift` with signature `hash(_ data: Data) -> [UInt8]` — no argument label. **A blanket find-and-replace of `CryptoKit.SHA256` to `SHA256` silently binds to the in-package type and fails to compile with "extraneous argument label data:". This was hit in the spike.** It needs a declared alias in exactly one file; declaring it in several is a module-scope redeclaration error, which was also hit.

Sites: `HomebrewContainmentReport.swift`, `TapOperationProtocol.swift`, `HomebrewDependencyPlan.swift` (3 refs), `DeviceLifecycleProtocol.swift`.

**3. Four CoreFoundation call sites in three files are unavailable on Linux.** `CFGetTypeID` / `CFBooleanGetTypeID` in `AgentDiagnosticsProtocol.swift`, `TapOperationProtocol.swift` and `OperationProtocol.swift`, plus `CFNumberIsFloatType` in the first.

**These do a security-relevant job: telling JSON `true` apart from the number `1` during strict decoding.** The spike used a throwaway `objCType` check purely to get a build; **that is not a proposed implementation.** Linux `NSNumber` under swift-corelibs-foundation behaves differently enough that this needs a designed, tested replacement with vectors proving bool-vs-number discrimination holds identically on both platforms. Getting it wrong silently accepts `1` where `true` is required.

**4. `platforms:` in Package.swift declares macOS only.** SwiftPM ignores it on Linux so it is intent rather than a blocker, but it should reflect reality once Linux is supported.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A batch document in docs/ is written and frozen first, stating that this changes no schema, no bound and no hash revision
- [x] #2 swift build succeeds on Linux for BrewMDMProtocol and BrewMDMProtocolTestTrust, and the full pnpm check still passes on macOS
- [x] #3 The CryptoKit/Crypto alias is declared in exactly one file and the in-package SHA256 type is still reachable and still used where it was before
- [x] #4 The CoreFoundation strict-decode replacement is a designed implementation, not a compile-only shim, and conformance vectors prove JSON true and the number 1 are discriminated identically on macOS and Linux
- [x] #5 A CI job builds this package on Linux and is required rather than advisory, so a future Darwin-only API cannot land unnoticed
- [x] #6 Generated bindings for all three languages are regenerated and drift-checked
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 pnpm check
- [x] #2 pnpm release:prepare (mandatory if anything under docs/ or release/ changed; format:check and secrets:check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Wave 46 implementation:
1. Map the four CoreFoundation strict-decoder sites, CryptoKit-qualified calls, SwiftPM manifest, Linux CI seam, and existing conformance-vector machinery.
2. Write and freeze the docs-first no-schema/no-bound/no-hash-revision batch document before source edits.
3. TDD the public strict decoders: capture REDs for JSON true versus number 1 and numeric kind handling, then implement one cross-platform classification helper and the single Crypto alias.
4. Add required Linux Swift build CI, regenerate drift-checked bindings/release artifacts, run focused macOS tests and a real Linux build, then pnpm check.
5. Run CodeRabbit because the decoder/helper and workflow contain branching; repair Critical/Warning findings, rerun affected checks, and obtain a final bounded correctness review before landing.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Wave 46 design freeze: docs/protocol-batch-2026-08-18-linux-swift-bindings.md was written before source edits. It freezes a no-cut change: no schema, bound, generated contract or hash revision changes. Strict integer classification is from original JSON tokens in StrictJSONPreflight, not Foundation NSNumber runtime type identity; CryptoKit/Crypto compatibility has one alias and preserves the package-local SHA256.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Wave 46 landed BMP-0008 in f675edd. The frozen docs-first batch changes no schema, bound, generated contract or hash revision. Swift Crypto 4.5.1 is resolved for Linux; conditional imports and the single-file BrewMDMCryptoSHA256 alias preserve the package-local SHA256. Raw-token preflight now rejects booleans before Foundation bridging while retaining each decoder's prior numeric syntax. macOS and Linux public-decoder parity vectors pass. Linux built BrewMDMProtocol and BrewMDMProtocolTestTrust and passed 132 XCTest plus 14 Swift Testing cases; pnpm check and the Linux gate both ended EXIT=0. The required Swift conformance context is a fail-closed aggregator over macOS and Linux. CodeRabbit used the m7kni plan with no Critical/Warning findings. Security review first blocked C0/H1/M0/L0 on advisory Linux CI; after the required-context repair the fresh verdict was PASS C0/H0/M0/L0. Exact-head Actions evidence is pending push.

Follow-up exact-head evidence: protocol head 94ef8f5 completed CI run 32183753594 successfully; the implementation-only commit f675edd had no standalone Actions run and was covered by that tracker head.
<!-- SECTION:FINAL_SUMMARY:END -->
