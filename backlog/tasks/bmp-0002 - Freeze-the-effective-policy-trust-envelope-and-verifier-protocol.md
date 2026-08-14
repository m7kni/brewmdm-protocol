---
id: BMP-0002
title: 'Freeze the effective-policy trust, envelope and verifier protocol'
status: Done
assignee: []
created_date: '2026-08-14 15:43'
labels:
  - historical
dependencies: []
ordinal: 2000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
**What was built:** Protocol v0.4 added effective-policy v1, policy-trust-bootstrap v1 and policy-trust-transition v1 schemas, canonical signed bytes, TypeScript/Swift decoders and verifiers, and a pure presence/admission evaluator — additive, with v0.1–v0.3 preserved byte/API-unchanged. It implements no control-plane authority, HTTP route, database persistence, or key custody itself.

**Binding source:** the seven approved decisions plus the corrected trust/custody/rollback packet recorded on control-plane#40 are the binding authority — issue #4's own text is a restatement, not the authority.

**Decisions:**
- Per-organization P-256 policy root with enrollment-bound trust bootstrap; a separate deterministic ES256/SHA-256 policy envelope with a portable 1 MiB limit.
- Monotonic key epoch with baseline/effective revisions where byte-identical retry is allowed but same-revision divergence is defined as equivocation.
- Root-authorized transition moves to exactly the next epoch and requires new-key proof-of-possession; after transition the new-epoch signature is mandatory, and an optional old-epoch signature may coexist only as compatibility evidence — it never authorizes old-only acceptance.
- Non-expiring last-known-good offline state with a closed presence/admission-only evaluator; the endpoint clock does not expire a valid offline policy or transition overlap.
- Policy package identities are server-resolved canonical tap plus token; formula and cask sections stay distinct; local-path installation is an explicit fixed deny. This deliberately does **not** reuse inventory's nullable-tap semantics.
- Evaluator ordering: every identity list is bytewise sorted and duplicate-free; open admission requires an empty allowed list; an allowlist with an empty list means deny-all; required/prohibited overlap is invalid; a required identity denied by its own admission rule is invalid; the pure evaluator defensively applies prohibited/denied before required/presence.

**Negative result:** the evaluator never resolves aliases, renames, taps, dependencies, versions or Homebrew operations, and never removes software — input identities are assumed already server/agent-resolved, including dependencies.

**Non-guessable specifics:**
- Effective-policy signed frame field order (each two-byte-length-prefixed): ASCII domain `brewmdm.effective-policy`, one-byte protocol version `0x01`, organization UUID bytes, device UUID bytes, baseline revision, effective revision, signing-key epoch, issued-at Unix seconds, 32-byte canonical payload SHA-256, canonical payload length. `signingKeyEpoch` is always the current/highest epoch; an effective-policy bundle never carries a newly acceptable trust root.
- Byte-first ingress rejects outer wire above 1,048,576 bytes before UTF-8/JSON decode (exactly 1,048,576 bytes is permitted once everything else validates); canonical payload is independently limited to the same 1,048,576 bytes; also rejects BOM, malformed UTF-8, duplicate decoded keys, unknown fields, non-scalar Unicode, excessive depth/nodes, invalid base64url.
- Package artifact `artifacts/brewmdm-protocol-0.4.0.tgz`; release checksum manifest `release/v0.4.0/SHA256SUMS`.

**Standing constraint:** bootstrap validation consumes caller-supplied expected organization, device, active device-key/fingerprint, device-authority version, configured canonical HTTPS origin and expected policy epoch — the protocol package itself does not authenticate a device session or authorize bootstrap issuance.

**Explicit non-goals:** control-plane/macOS-agent implementation, HTTP/route contract, signing/wrapping key, database migration, device-session definition, activation, UI, MDM integration, Homebrew mutation, production deployment.

SHA anchor: v0.4 at `2de877d63d181319781532299f51084d3b33323e`.

Condensed from GitHub issues #4; originals at docs/history/issues/0004.md.
<!-- SECTION:DESCRIPTION:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Shipped protocol v0.4 (effective-policy v1, policy-trust-bootstrap v1, policy-trust-transition v1) — trust bootstrap, signed envelope, and a pure presence/admission evaluator — additive over v0.1-v0.3. From issue #4.
<!-- SECTION:FINAL_SUMMARY:END -->
