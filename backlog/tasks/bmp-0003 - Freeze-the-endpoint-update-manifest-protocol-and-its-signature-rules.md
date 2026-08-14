---
id: BMP-0003
title: Freeze the endpoint-update manifest protocol and its signature rules
status: Done
assignee: []
created_date: '2026-08-14 15:43'
labels:
  - historical
dependencies: []
ordinal: 3000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
**What was built:** A reproducible non-production endpoint-update package artifact plus byte-exact signed test-root manifest/rollback vectors was added, generated through the real generator rather than hand-edited, with macos-agent wired to consume it via a generated binding (#6). Separately, the Go endpoint-update verifier's missing low-S signature enforcement was closed (#13). A believed whitespace-handling bug in the Go resolve-response null-assignment decoder was investigated and found not to exist (#14).

**Non-guessable specifics:**
- Vectors live in `vectors/valid/endpoint-update-v1.json`, carrying `packageBase64` and `rollbackPackageBase64` beside the signed active/rollback manifests; each decodes to exactly 31 bytes matching its manifest's declared SHA-256. macos-agent consumes them via `EndpointUpdatePublishedTestVectorsV1.endpointUpdateV1()` from `BrewMDMProtocolTestTrust`.
- The canonical low-S rule for endpoint-update signatures is documented at `docs/endpoint-update-trust-model.md`.

**Trap identified and then closed (#6):** an intermediate state proved combined verify/stage/rollback behavior worked, but against a fixture hand-copied into `EndpointUpdateTestRootVerifierTests.swift` in macos-agent rather than the protocol repository's published vector consumed through a pinned/generated seam — this was explicitly flagged as leaving the cross-repository source-of-truth contract unproven despite the behavior being correct. The copied fixture was later removed in favor of the generated consumption seam.

**Correction/bug (#13):** the Go endpoint-update verifier validated P-256 IEEE-P1363 signatures with `ecdsa.Verify` but did not enforce the documented receiver-side low-S requirement, unlike the other runtimes — replacing a valid `s` with `N-s` (the canonical high-S transform) previously created a distinct *accepted* signature for the same message, but only in Go. Fixed to reject high-S manifest and rollback signatures before accepting authority.

**Correction (#14):** it was believed the Go resolve-response decoder compares `json.RawMessage` directly against literal bytes `null`, so valid JSON whitespace around null would be rejected even though TypeScript and Swift accept it and the same Go decoder already trims `pollAfterSeconds`. This was WRONG — Go's `encoding/json` normalizes the nested `json.RawMessage` token to `null` during unmarshal, so the raw byte comparison is not actually whitespace-sensitive. Verified directly with `TestResolveResponseAcceptsWhitespaceAroundNullAssignment` and `TestResolveResponseAcceptsWhitespaceAroundNullRollbackAssignment`, both passing before any source change; temporary probe tests were then removed with no commit. No fix commit was made — closed stale on direct reproduction against main (`75a455ff`).

**Standing constraint (#6):** ordinary production verification must continue to reject the test root at all times; no production root, signing credential, endpoint mounting, installer hand-off, public distribution, Secure Enclave use, or expansion of root-helper authority was introduced. Deliberate scope boundary: test-fixture completeness only — does not authorize production roots, release credentials, endpoint mounting, installation authority, or public distribution.

**Evidence boundary (#13):** source/test proof only; no signing key, artifact, workflow dispatch, vault, production root or live host work claimed.

SHA anchors: #6 final at protocol `9fff0e8cc1723c2810b23c130c327a75fca47813` / macos-agent `dfef32694f9e5ca3c9b250a2d0b0e11127e318b4`; #13 (and #16) fix at `3092964f42f98f69219a8b1d3db3bd30fd25f54f`.

Condensed from GitHub issues #6, #13, #14; originals at docs/history/issues/0006.md, docs/history/issues/0013.md, docs/history/issues/0014.md.
<!-- SECTION:DESCRIPTION:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Replaced a hand-copied macos-agent test fixture with a generator-produced published endpoint-update vector, closed a Go low-S signature enforcement gap, and disproved a suspected Go null-whitespace decoding bug. From issues #6, #13, #14.
<!-- SECTION:FINAL_SUMMARY:END -->
