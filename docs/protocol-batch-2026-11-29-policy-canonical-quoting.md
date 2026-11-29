# Protocol batch 2026-11-29: RFC 8785 strings in the v2 and v3 policy canonical payload

Status: cut with this change. #67 (BMP-0029).

## What changes

The Go writer of the effective-policy v2 and v3 canonical payload (`quoteJSON` in
`go/protocol/effective_policy.go`, used by `CanonicalizeEffectivePolicyPayloadV2` and
`CanonicalizeEffectivePolicyPayloadV3`) writes every string as an RFC 8785 (JCS) string instead
of through `strconv.Quote`. It now shares the v4 string writer (`appendPolicyJSONStringV4`). Both
canonicalisers refuse a payload whose strings are not valid UTF-8 (a value built in Go rather than
decoded), because RFC 8785 has no form for it.

Swift and TypeScript already wrote RFC 8785 strings and do not change: for v2
`canonicalJSONString` in `EffectivePolicyProtocol.swift` and `JSON.stringify` in
`effective-policy.ts`, for v3 `JSONEncoder` in `VersionLockProtocolV1.canonicalEffectivePolicyPayloadV3`
and `JSON.stringify` in `version-lock.ts`.

## Why

`strconv.Quote` writes Go escapes. For schema-valid `upgradeSafety` `targetVersion` text it
emitted `\x01`, `\v`, `\x7f` and `\U000e0001` (not JSON at all) and escaped DEL, C1 controls,
U+00A0, U+00AD, U+FEFF, U+2028, U+2029 and private-use scalars that RFC 8785 writes literally. The
canonical payload is hashed into the signed envelope, so a Go-built bundle for such a version was
refused by the Swift and TypeScript readers, and a bundle they would accept was refused by Go. #148
characterised the difference; there is no backwards compatibility before v1, so the fix is to
write the canonical form.

## Exact scope

- Wire effect: canonical payload bytes, `canonicalPayloadLength` and `canonicalPayloadSha256`
  change only for a v2 or v3 payload whose `targetVersion` holds one of the differing scalars.
  `targetVersion` is the only free-text string in either payload; every other string is held to an
  ASCII pattern by the schema, so its bytes cannot change.
- Acceptance set: Go now accepts the bundles Swift and TypeScript accept for those inputs and
  refuses bundles whose digest covers the old Go bytes. No other payload changes.
- Not in scope: v4 (already RFC 8785), the signed byte layout, the schemas and every
  `*-limits.v1.json` file. No numeric bound moves.

## Proof

- `vectors/valid/effective-policy-v2.json` gains `canonicalQuoting`: 17 schema-valid
  `targetVersion` values (C0 controls, DEL, C1, separators, format and private-use scalars, a
  non-BMP tag, HTML-sensitive text, escaped literals, a literal backslash before `u2028`,
  printable non-ASCII). Each replaces the `targetVersion` of the `upgradeSafetyCanonicalization`
  payload and carries the canonical bytes, length and digest, computed independently of all three
  writers. The cases hold only the text, not a whole payload, so the vector file stays within the
  ingress nesting depth that `TestEffectivePolicyV2PreflightLimitBoundaries` applies to it. The
  Go, Swift and TypeScript suites each run every case through their v2 writer and, with only
  `schemaRevision` changed, through their v3 writer.
- `go/protocol/effective_policy_canonical_quoting_test.go` keeps the legacy `strconv.Quote`
  fragment of each case as the change record and asserts the v2 and v3 output is the hand-written
  RFC 8785 form, that a digest over the RFC 8785 bytes is accepted and one over the legacy bytes is
  refused, and that invalid UTF-8 is refused.

## Hash revisions

No schema, limits file or signed byte layout changes. No hash revision moves. The existing signed
vectors are unchanged byte for byte; their payloads hold only ASCII text.

## Consumers

- control-plane (Go): repin. It builds v2 and v3 canonical payloads with this package, so its
  signed bundles change for the differing `targetVersion` inputs only.
- macos-agent (Swift): repin. Its reader's bytes do not change; the repin proves it compiles and
  that its signature tests still pass against this revision.
