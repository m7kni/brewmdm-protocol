# Protocol batch — Linux Swift bindings, 2026-08-18

## Status and revision boundary

This document freezes BMP-0008 before implementation. The batch makes the existing Swift package
build and test on Linux. It changes no JSON schema, generated binding, numeric or byte bound,
canonical encoding, protocol hash input, or hash revision. It is not a protocol cut and does not
require either consumer to repin.

The implementation may change only the Swift package's platform compatibility, strict-decoder
internals, focused conformance tests, release archive, and required CI coverage. All existing wire
bytes that are valid remain valid, and every invalid boolean-for-integer or non-canonical numeric
token remains invalid.

## 1. Frozen strict-decoding design

Foundation's bridged JSON values are not the authority for distinguishing JSON booleans from
numbers. Their `NSNumber` representation differs between Darwin Foundation and swift-corelibs-
foundation, and an Objective-C runtime type test is unavailable on Linux.

`StrictJSONPreflight` already parses the original UTF-8 JSON token stream before
`JSONSerialization`. The Linux-compatible implementation uses that parser to classify every
integer member consumed by the three affected public decoders:

- agent diagnostics configuration;
- tap operation records; and
- operation records.

Diagnostics fields and tap fields that were already canonical retain their existing canonical
unsigned-token rule. Formerly CoreFoundation-only nested tap fields and operation fields retain their
existing whole-number rule, including numeric fraction or exponent spellings that evaluate to a whole
number, but preflight requires their original token kind to be a JSON number.
Therefore `true` and `false` are rejected from the original bytes before Foundation can bridge
them, without silently tightening the operation wire contract. The later range conversion may read
the already-classified numeric value but must not try to rediscover its JSON kind with CoreFoundation
or `NSNumber.objCType`.

Member-name classification is valid for nested records because these protocols give every integer
member a fixed semantic type wherever that member name occurs. The focused tests must enumerate the
sets used by each decoder so a future integer field cannot be added without strict token coverage.

Conformance vectors exercise the public decoders rather than only the helper. On both macOS and
Linux they must prove that JSON `true` and number `1` have different outcomes and preserve each
decoder's prior numeric-token rules.

## 2. Frozen cryptography compatibility seam

The package depends on `apple/swift-crypto` for Linux. One module-scope compatibility file imports
`CryptoKit` when available and otherwise imports `Crypto`, and declares the Crypto SHA-256 alias
exactly once. Existing module-qualified Crypto SHA-256 call sites use that alias. Other cryptographic
types continue to use the API-compatible module imported by their source file.

The package's own pure-Swift `SHA256` type remains present and reachable. Existing unqualified calls
to its `hash(_:)` API are not rewritten, and focused coverage pins both implementations' intended
resolution.

## 3. Required proof

Before this batch can land:

1. focused macOS tests pass through each affected public decoder, including boolean, integer,
   fractional, and exponent token cases;
2. Linux builds succeed for both `BrewMDMProtocol` and `BrewMDMProtocolTestTrust`, and the same public
   decoder tests pass on Linux;
3. CI contains a required Linux Swift job running both product builds and the Swift tests;
4. generation drift checks show no schema or generated-binding change;
5. the release archive is regenerated because this document and the Swift package are archived; and
6. the full repository gate passes on macOS.

Any implementation that merely makes the CoreFoundation references compile, classifies values from
`NSNumber.objCType`, changes a wire contract, or permits JSON `1` where a boolean is required is
outside this freeze.
