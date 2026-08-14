---
id: BMP-0004
title: Make strict JSON ingress and canonical encoding agree across three languages
status: Done
assignee: []
created_date: '2026-08-14 15:43'
labels:
  - historical
dependencies: []
ordinal: 4000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
**What was built:** Three strict-ingress/canonical-encoding investigations across TypeScript, Go and Swift. One real bug was fixed (#3), one was found already fixed by prior unrelated work and closed stale (#15), and one cross-runtime canonical-JSON divergence was fixed in Swift (#16).

**Correction/bug (#3):** it was believed `decodeDeviceEnrollmentTransportV1` (`typescript/src/device-authentication.ts`) rejected unpaired surrogates uniformly; this was WRONG — it accepted an otherwise-valid initiation whose non-authoritative `proposedDeviceName` ended in a JSON-escaped terminal high surrogate `\ud800`. The pre-existing test fixture had only failed for an unrelated reason (a following code unit tripped the old predicate), masking that the terminal case was never actually handled. Both raw device-ingress scalar-check decoder classes needed the fix; valid supplementary scalar pairs must remain accepted. Landed as part of the v0.3 release commit `c4671993c99d75dbce4402a9beb8ce479d5a5f9c` rather than as its own commit.

**Correction (#15):** it was believed the Go inventory-v2, effective-policy and containment-report decoders preflight structure but do not reject duplicate object member names (unlike the existing strict operation decoder), and that `encoding/json` would silently keep the last value contrary to the frozen duplicate-member rule. This was WRONG as of main (`75a455ff`) — all 12 same-value/conflicting-duplicate probes at root and nested depth across the three decoders passed before any change, because the shared `jsonPreflight.object` recursive guard (landed earlier in unrelated short-SHA commit `97556ae`) already covered them. Redundant tests were removed rather than committed, to avoid permutation-only coverage. No code change; closed stale.

**Correction/bug (#16):** Swift inventory-v2's canonical JSON writer escaped only quote and backslash while validation permitted control characters in catalogue strings, so a validated newline could produce invalid JSON diverging from Go/TypeScript output bytes. Fixed to canonically escape every JSON control character (all 32 C0 controls), matching Go and TypeScript exactly. Standing constraint on the fix's scope: the resolution must not broaden accepted vocabulary — the frozen resolution is the narrowest one, exact canonical escaping matching Go/TypeScript; no limits change or compatibility path was introduced.

SHA anchor: #16 fix (shared commit with #13) at `3092964f42f98f69219a8b1d3db3bd30fd25f54f`.

Condensed from GitHub issues #3, #15, #16; originals at docs/history/issues/0003.md, docs/history/issues/0015.md, docs/history/issues/0016.md.
<!-- SECTION:DESCRIPTION:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Fixed a TypeScript unpaired-surrogate ingress gap and a Swift canonical-JSON control-character escaping gap; confirmed a suspected Go duplicate-member decoding gap was already closed by prior unrelated work. From issues #3, #15, #16.
<!-- SECTION:FINAL_SUMMARY:END -->
