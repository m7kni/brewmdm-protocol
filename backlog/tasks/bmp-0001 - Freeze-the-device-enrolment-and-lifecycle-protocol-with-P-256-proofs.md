---
id: BMP-0001
title: Freeze the device enrolment and lifecycle protocol with P-256 proofs
status: Done
assignee: []
created_date: '2026-08-14 15:43'
labels:
  - historical
dependencies: []
ordinal: 1000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
**What was built:** Protocol v0.2.0 froze the wire contract for interactive device enrollment and P-256 device-session authentication (issue #1); v0.3.0 then added dual-proof P-256 key rotation and two-stage owner-approved re-enrollment on top of it, preserving every v0.2 schema/vector/API unchanged (issue #2). Both control-plane and macos-agent consumed the frozen SHAs.

**Decisions:**
- 65-byte uncompressed SEC1/X9.63 P-256 public keys, 64-byte IEEE-P1363 `r || s` signatures, ES256/SHA-256 only, strict low-S — frozen because control-plane's approved decision packet (#30) is the binding authority for this contract.
- Signed bytes use a fixed field order with unsigned big-endian length prefixes; no field may depend on JSON member order, locale, platform integer layout, or client-selected time — this is what makes the signed bytes deterministic and cross-language verifiable.
- Enrollment transport follows a strict two-proof order: initiate with a server-owned pre-approval challenge, prove key possession, obtain owner approval, obtain a fresh claim-consumption challenge using the claim secret, then complete with fresh proof and atomically mint the first session.
- v0.3 lifecycle: four proof kinds with exact route registrations; two distinct rotation challenges whose remaining fields must agree; tenant-neutral zero fields before owner selection, version-bound fields after; server-derived SHA-256 fingerprint of the 65-byte SEC1 key; exact raw initiation-body digests; closed ingress; 8KiB rotation limit and 16KiB re-enrollment limit.

**Non-guessable specifics:**
- 32-byte claim/session credentials; eight-character Crockford Base32 locator codes; PostgreSQL-issued timestamps are echoed by clients and never client-generated.
- v0.3 domain separator `brewmdm.device-lifecycle`, version 1, exactly 17 length-prefixed frames — the binding authority is control-plane #35's body plus correction comments `5165958411` and `5165980274`, not issue #2's own text.
- Published v0.3.0 artifact hashes: `brewmdm-protocol-0.3.0.tgz` 29,323 bytes, SHA-256 `0da4792db829bcc215b2298e577a524dc1135a41021ddec37fc4b8f22a44013d`; `brewmdm-protocol-v0.3.0.tar.gz` 102,513 bytes, SHA-256 `f3079a0905ba858acbdc493dae50f3819902601879653f7147c4617c54228480`; `SHA256SUMS` 190 bytes, SHA-256 `f53df4254707f7be10f0a0f16190d6cb7cc0f25e62f58a662e4ba7cce195bee5`.

**Standing constraint:** replay admission is control-plane/PostgreSQL authority, not a codec claim; claim credentials are headers-only and deliberately absent from lifecycle JSON/vectors.

**Corrections / traps (release-evidence gates):**
- v0.2: an initially-green local gate (schema 10/10, TypeScript 35/35, Swift 31/31) was explicitly **not** treated as release evidence. Independent adversarial review found three Important gaps that had to close before publication: (1) byte-oriented strict JSON ingress must precede decode in both TS and Swift so encoded-size limits, duplicate keys, invalid UTF-8 and unpaired surrogates cannot be normalized away by a generic JSON parser; (2) the proof registry must be enforced in schema and both codecs exactly — `enrollment-key-possession` only via `POST /agent/v1/enrollment/complete`, `device-session` only via `POST /agent/v1/authentication/session`; (3) structural `r=1,s=1` fixtures were fake and were replaced with genuine distinct low-S ES256/P1363 signatures under the fixture P-256 key, with every signed-field substitution proven to fail verification in both languages.
- v0.3: adversarial review returned FAIL pending three Important corrections (no Critical) before release; again the prior green full local gate was not treated as release evidence until fixed: (1) schema/docs accepted non-negative authority version/generation while both codecs rejected zero outside tenant-neutral possession — a schema/codec divergence; (2) verification-URI closure diverged across schema/TypeScript/Swift, accepting `https:// ` or inconsistent control characters instead of reusing the v0.2 rule; (3) a valid claim-created vector encoded a 3900-second claim interval when the binding exact claim lifetime is 600 seconds, and no codec enforced that lifetime.

**Negative results / non-goals:**
- v0.2 deliberately did not build: HTTP routing, PostgreSQL, tenant authority, WebAuthn, Secure Enclave/Keychain storage, actual network sessions, inventory upload envelopes, device commands, key rotation implementation, signing/notarisation, control-plane code.
- v0.3 deliberately did not build: HTTP/storage/tenant authority, replay/race admission, Keychain/Secure Enclave state, inventory upload, commands, rotation policy, release signing/notarisation, production promotion.
- v0.3: no SBOM, provenance attestation, signature or public-registry publication is claimed for this release. Immutable releases are enabled and the active no-bypass `v*` ruleset rejects tag update/deletion.

**Noise, not signal:** commit `ea2a6d9a13c5fa7c77c3c63e462ec264b1c6793c` later resolved an unrelated Dependabot nanoid alert and inherited a `Closes #2` footer that changed no issue state or lifecycle contract.

SHA anchors: v0.2.0 at `77c80e3f92452102a10d113a2506862fc10cff5f`; v0.3.0 tag at `c4671993c99d75dbce4402a9beb8ce479d5a5f9c`.

Condensed from GitHub issues #1, #2; originals at docs/history/issues/0001.md, docs/history/issues/0002.md.
<!-- SECTION:DESCRIPTION:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Shipped protocol v0.2.0 (device enrollment + P-256 device-session auth) and v0.3.0 (key rotation + owner-approved re-enrollment lifecycle proofs), each only after adversarial review closed pre-release gaps that a green local gate had missed. From issues #1, #2.
<!-- SECTION:FINAL_SUMMARY:END -->
