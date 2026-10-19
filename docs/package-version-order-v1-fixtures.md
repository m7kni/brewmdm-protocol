# Package version order v1 — foundation and fixture handoff

BMP-0028 (version ceiling schemas limits and fixture foundation) implements only the contract and
generation slice of the root-frozen batch. No comparator, strict codec, capability advertisement,
consumer enforcement, signed v4 fixture or release artifact is implemented by this slice.

## Authoritative inputs

- `schema/package-version-order-limits.v1.json`
  is the sole new numeric authority. Existing effective-policy and authentication-v2 registries keep
  their separate, unchanged aggregate/ingress authorities.
- `vectors/comparison/package-version-order-v1.json`
  contains string operands and independently specified relation/reason expectations.
- `vectors/comparison/package-version-order-bytes-v1.json`
  contains raw-byte operands as lowercase, even-length hex. Decode hex to bytes; do not decode to a
  replacement string before calling the real byte adapter.
- `vectors/comparison/package-version-order-utf16-v1.json`
  contains JavaScript string operands as UTF-16 code-unit arrays. Construct each operand with
  `String.fromCharCode(...codeUnits)`. Do not encode or repair it before calling the string API.
  This is JS-only malformed-string coverage, not Swift malformed-UTF-8 evidence.

These are **comparison test descriptors**, not endpoint records. They deliberately live outside
`vectors/valid` and `vectors/invalid`, whose existing consumer validators classify endpoint records.
No existing validator is changed or weakened to accommodate the descriptors. TypeScript packaged
mirrors have the same basenames under `typescript/vectors/`; generation checks byte identity.

Each document has exactly `fixtureKind`, `contract`, `expectationSource` and `cases`. Every case has
`id`, `kind`, `relation`, `reason`, plus exactly one operand pair: `left`/`right`, `leftHex`/`rightHex`,
or `leftCodeUnits`/`rightCodeUnits`. A comparable result has an empty reason. Incomparable reasons
are the closed reviewed vocabulary. Unknown kinds are intentional inputs, not malformed fixtures.
Each `-swapped` case reverses comparable signs and preserves incomparable reasons. Expected answers
come from the reviewed R table, decimal coordinates, grammar and pair-wide reason precedence;
no helper implementation generated them. Boundary strings were materialized from the sole registry,
not from separately typed numeric limits. Future boundary tests must still construct exact/one-over
inputs from that registry; these materialized fixtures are examples, not runtime limit authorities.

## Generated public data APIs (present, not runtime validation)

Generator: `typescript/scripts/generate-package-version-order.mjs`, wired into both package
`generate` and `generate:check`. It owns both new schemas and all files listed below. Do not hand
edit its outputs. Policy v4 inherits v3 unchanged except identity/revision and the new ceiling term.
Candidate v2 references authentication-v2's UUID definition and generates its count from the existing
authentication-v2 registry; neither the old candidate enum nor any old API is widened.

| Language | Generated source and API |
| --- | --- |
| Go | `go/packageversion/generated.go`: `ComparisonTextUtf8BytesV1`, `MaximumFormulaRevisionV1`, `VersionCeilingsEntriesV1` (`uint64`); `RelationV1`, `ReasonV1`, `ComparisonV1{Relation, Reason}`. Relation constants are `RelationLessV1`, `RelationEqualV1`, `RelationGreaterV1`, `RelationIncomparableV1`; reasons use `ReasonNoneV1`, `ReasonUnknownKindV1`, `ReasonInvalidTextV1`, `ReasonVersionTooLongV1`, `ReasonFloatingVersionV1`, `ReasonUnsupportedSyntaxV1`, `ReasonRevisionOutOfRangeV1`. |
| Swift | `swift/Sources/BrewMDMProtocol/Generated/PackageVersionOrderV1.swift`: `PackageVersionOrderLimitsV1` (same lower-camel registry member names, `UInt64`), `PackageVersionRelationV1`, `PackageVersionReasonV1`, `PackageVersionComparisonV1(relation:reason:)`. Comparable reason is `.none`. |
| TypeScript | `typescript/src/package-version-order-generated.ts`, re-exported by `src/index.ts`: `packageVersionOrderLimitsV1`, `PackageVersionRelationV1`, `PackageVersionReasonV1`, `PackageVersionComparisonV1` (`relation`, `reason`). Comparable reason is `""`. |

All languages also receive separate `VersionCeilingV1`, policy-v4 payload/envelope models and
`ReaderCapabilityCandidateV2` models. Go policy models live in
`go/protocol/effective_policy_v4_generated.go`, candidate models in
`go/deviceauthv2/reader_candidate_v2_generated.go`. Swift names the envelope
`EffectivePolicyEnvelopeV4`; Go and TypeScript name it `EffectivePolicyBundleV4`. Schema-ID constants
and the exact enforcement-capability string are generated. TypeScript exports both new schemas,
the required authentication-v2 schema dependency, the sole new limits registry and all three fixture
mirrors. Package preparation includes them; root still owns archive regeneration and package proof.

Models can represent invalid input. Synthesized Codable, Go JSON unmarshalling and TypeScript types
are not strict codecs or evidence of support. Schemas enforce closed shapes, supported maximum
syntax, formula revision range and per-field maxima. They do not enforce tuple sorting/identity-only
uniqueness, complete raw-envelope budgets, authenticated capability admission, canonicalization or
signature framing; the strict codec owner must enforce those against original v4 bytes.

## Next-owner seams (not implemented or silently exported)

The frozen logical helper is `ComparePackageVersionsV1(kind,left,right) -> relation/reason` with a
separate real raw-byte adapter. Language helper function spellings and concrete adapter signatures
remain for review in the helper grants, as the batch requires; this foundation freezes generated
data types only. Helper owners should add only their own source/tests. Shared generator, exports,
manifest and authoritative fixtures remain a single-owner seam; return requested additions to root.

Suggested exclusive implementation files are `go/packageversion/compare.go`,
`swift/Sources/BrewMDMProtocol/PackageVersionOrder.swift`, and
`typescript/src/package-version-order.ts`. These files do not exist yet. Go/Swift read the same
repository fixture inputs; TypeScript may consume the byte-identical packaged mirrors.

Reserve `vectors/valid/effective-policy-v4.json`, `vectors/invalid/effective-policy-v4.json`,
`vectors/valid/reader-capability-candidate-v2.json`, and
`vectors/invalid/reader-capability-candidate-v2.json` for the separately granted strict-codec/vector
owner. No placeholder is created that could be mistaken for signed or authenticated conformance.
The latter owner must prove original-byte request digest/proof-v2 binding and tagged/legacy
refusal separately; comparison fixtures prove none of that.
