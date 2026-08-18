# Protocol batch — per-formula licence truncation, 2026-08-18

## Status and batched revision boundary

This document freezes the BMP-0007 part of the Wave 46 protocol batch before any schema edit. It is
one contract inside the same immutable revision as BMP-0009 and BMP-0011, followed by one repin per
consumer.

The affected record is `formula` in `homebrew-inventory-content:v1`. Add one required Boolean member,
`licenseTruncated`, beside the existing required nullable `license` member. It is present on every
formula record:

- `false` means the source licence was absent or its exact bytes fitted the protocol bound;
- `true` means the source licence exceeded the bound, the formula record was retained, and `license`
  was replaced with `null` rather than truncated; and
- `licenseTruncated: true` with a non-null `license` is invalid.

The marker is not optional. A missing marker, a non-Boolean marker, or an inconsistent true/non-null
pair invalidates the record. `license: null, licenseTruncated: false` remains the representation for a
genuinely absent source licence and is distinguishable from bounded degradation.

## Bounds and projection

`licenseExpressionUtf8Bytes` remains exactly 255 in `schema/protocol-limits.v1.json`. It remains the
only normative byte bound for a retained licence expression and all three language implementations
must consume that generated value. This cut does not raise or duplicate the bound.

Projection applies the bound per formula before constructing protocol content. An expression at or
below 255 UTF-8 bytes is retained exactly with `licenseTruncated: false`. An expression above 255
bytes becomes `license: null, licenseTruncated: true`. Other invalid source content, package-count
overflow and canonical-content overflow remain batch failures; this exception is deliberately
narrow.

The current `overBound` fixture is only 256 synthetic `a` bytes and is not acceptance evidence. This
batch replaces it with the exact measured 340-byte `krb5` expression:

```text
BSD-2-Clause AND BSD-2-Clause-first-lines AND BSD-3-Clause AND BSD-4-Clause AND Brian-Gladman-2-Clause AND CMU-Mach-nodoc AND FSFULLRWD AND HPND AND HPND-export2-US AND HPND-export-US AND HPND-export-US-acknowledgement AND HPND-export-US-modify AND ISC AND MIT AND MIT-CMU AND OLDAP-2.8 AND OpenVision AND (BSD-2-Clause OR GPL-2.0-or-later)
```

The conformance vector projects those exact bytes to a retained, flagged formula next to an ordinary
unflagged formula. Tests assert its 340-byte measured length, that the marker is required, that the
source bytes are not prefix-truncated, and that the 255-byte bound remains the value applied by Go,
Swift and TypeScript.

## Hash and generated surface

Adding a required canonical member changes exact content bytes. In this one batch:

- `brewmdm.homebrew-inventory-content/v1.1` advances to
  `brewmdm.homebrew-inventory-content/v1.2`; and
- `brewmdm.homebrew-inventory-content/v2.1` advances to
  `brewmdm.homebrew-inventory-content/v2.2`, because v2 canonically embeds v1 content and also gains
  the BMP-0011 availability member.

The v1 and v2 schema IDs remain unchanged. Generated Go, Swift and TypeScript models, canonical
writers, strict decoders, shared vectors and release artifacts change together. No compatibility
decoder accepts the old required-member shape under the new hash revisions.

## Consumer boundary

The protocol cut proves strict representation and cross-language canonical agreement. BMA-0032 owns
macOS source projection, diagnostic exposure and proof that one over-long expression no longer drops
the snapshot. A repin alone proves compilation, not that a consumer reads or emits
`licenseTruncated`.
