# Canonicalization and validation

The three JSON Schema 2020-12 documents in `schema/` are the authoritative structural
definitions for normalized Homebrew inventory content v1, metadata v1, and snapshot v1.
The numeric limits in `schema/protocol-limits.v1.json` and the rules below are part of the
same wire contract. A conforming implementation must apply both; JSON Schema cannot express
every byte, aggregate, ordering, membership, or digest rule.

Raw `brew info --json=v2` collection and projection are not protocol operations. Protocol
validation starts with a normalized content, metadata, or snapshot wire value.

## Byte-oriented ingress

A byte-oriented decoder must reject an input before full decoding or schema traversal when
any of these conditions occurs:

- the input is not well-formed UTF-8 JSON text, including a leading byte-order mark;
- any object contains a duplicate member name, at any depth;
- the complete encoded input is larger than 33,554,432 bytes for content, 65,536 bytes for
  metadata, or 35,651,584 bytes for a snapshot;
- container nesting is deeper than 8; or
- the aggregate JSON node count is larger than 1,000,000.

The encoded-byte count includes every byte received, including insignificant JSON whitespace.
The maximum is inclusive; the next byte is rejected. A streaming decoder may combine these
checks with tokenization, but must abort at the first crossed bound without constructing the
unbounded value.

The root object or array has nesting depth 1. Entering each child object or array increments
the depth; scalar values do not increment it. Every object, array, string, boolean, number, and
null value counts as one aggregate JSON node. Object member names do not count as nodes. Empty
objects and arrays each count as one node.

Duplicate names are compared after JSON string escape decoding. A decoder must detect them
before any last-name-wins or first-name-wins projection can discard evidence. The raw duplicate
fixture and the deterministic large-input recipes are indexed by
`vectors/invalid/manifest.json`.

APIs accepting an already-parsed JSON data model are not wire-ingress APIs. They still enforce
schema and semantic value rules, but cannot prove that the original bytes had unique member
names or met a byte-ingress limit.

## Validated data model

All objects are closed unless a future schema explicitly says otherwise. Unknown members are
invalid at every depth. Selected strings must be non-empty where the schema requires it, contain
only Unicode scalar values, contain no C0 (`U+0000` through `U+001F`) or C1 (`U+007F` through
`U+009F`) controls, and encode to at most 8,192 UTF-8 bytes. The schema's `maxLength` is only a
necessary code-point bound; implementations must perform the UTF-8 byte check separately.
No Unicode normalization or case folding is performed.

Content must use exactly:

- `hashRevision`: `brewmdm.homebrew-inventory-content/v1`
- `sourceFormat`: `homebrew-info-json-v2`

The combined number of formula and cask records is at most 20,000. Each formula has between 1
and 128 installed-version records, and the sum of installed-version records across all formulae
is at most 20,000.

Arrays carry semantic order and are never silently reordered during validation or
canonicalization:

1. Formula identities are strictly increasing and unique within `formulae`.
2. Cask identities are strictly increasing and unique within `casks`.
3. Installed version strings are strictly increasing and unique within each formula.

Identity comparison first places a null tap before every non-null tap. If both taps are
non-null, compare their unsigned UTF-8 byte sequences lexicographically; if equal, compare token
bytes the same way. Installed versions use the same unsigned UTF-8 byte comparison. A shorter
byte sequence sorts first when it is an exact prefix. Formula and cask identity domains are
separate, so the same tap and token may occur once in each kind.

A non-null `linkedVersion` must byte-for-byte equal one of that formula's installed `version`
values. A cask with `pinned: false` must have `pinnedVersion: null`; a cask with `pinned: true`
must have a non-null `pinnedVersion`. No relationship between `pinnedVersion` and
`installedVersion` is implied in v1.

`collectedAt` is an existing Gregorian calendar instant written exactly as
`YYYY-MM-DDTHH:mm:ss.sssZ`. It uses uppercase `T` and `Z`, exactly three fractional digits,
UTC only, seconds `00` through `59`, and a calendar-valid date. Leap seconds are not accepted.
Source-version tokens are non-empty and contain no Unicode whitespace or control characters.

## Canonical content bytes

Canonicalization accepts only content that already passed structural and semantic validation.
It does not sort caller arrays, normalize Unicode, repair linked or pinned state, or accept a
snapshot or metadata value in place of content.

Canonical content uses the RFC 8785 JSON Canonicalization Scheme rules for this schema's
number-free value subset:

- emit no insignificant whitespace;
- emit object member names in lexicographic ECMAScript/UTF-16 code-unit order;
- retain array order exactly;
- emit `null`, `true`, and `false` in lowercase;
- escape a quotation mark as `\"`, a reverse solidus as `\\`, and do not escape `/`;
- emit all other permitted Unicode scalar values directly as UTF-8; and
- perform no Unicode normalization.

The canonical content schema intentionally contains no JSON numbers. Canonical output must be
at most 33,554,432 UTF-8 bytes, inclusive. Ordinary transport JSON may contain insignificant
whitespace and arbitrary object-member order. An API that verifies exact canonical input bytes
is therefore distinct from an API that parses and canonicalizes an ordinary transport value.
The phrase *non-canonical content* refers to invalid semantic array ordering or uniqueness, not
to transport whitespace or object-member order.

The content digest is SHA-256 over exactly those canonical UTF-8 bytes. Encode the 32 digest
bytes with the RFC 4648 URL-safe base64 alphabet, without `=` padding. The result is 43 ASCII
characters. Metadata is excluded from the digest. A snapshot is valid only when `contentHash`
equals a fresh digest of its validated `content`; a schema-valid but unequal digest is a
`digest-mismatch`.

`vectors/valid/homebrew-inventory-v1.json` fixes the canonical string, its UTF-8 byte length,
and its digest as repository data. Implementations must not derive their expected test value
with the implementation under test. The invalid manifest uses five stable conformance error
codes: `invalid-json`, `duplicate-key`, `limit-exceeded`, `invalid-content`, and
`digest-mismatch`.

## Invalid-vector recipes

`vectors/invalid/manifest.json` is language-neutral input data. A `patched` source deep-copies
the named top-level member of the valid golden file and applies its operations in order. Paths
are RFC 6901 JSON Pointers. `add` creates the named object member and `replace` replaces the
existing member or array element. String repetition counts Unicode scalar occurrences, while
every field ending in `Bytes` is a UTF-8 byte count.

Generated text recipes have these exact meanings:

- `pad-json-to-encoded-bytes` serializes the named valid value with the number-free RFC 8785
  rules above, then appends ASCII spaces until the declared encoded length is reached.
- `nested-arrays` emits the declared number of `[` bytes, then `null`, then the same number of
  `]` bytes.
- `flat-null-array` emits one JSON array containing exactly `scalarNodes` null values.

Generated value recipes deep-copy the applicable first golden record for all fields not named
by the recipe:

- `repeat-string-at-pointer` replaces the target string with `text` repeated `count` times.
- `indexed-casks` emits no formulae and `count` casks. Each cask has a null tap and an ASCII
  token `cask-` followed by its zero-based index padded to five decimal digits.
- `indexed-installed-versions` emits no casks and the declared number of formulae. Formula
  tokens use `formula-` plus a five-digit zero-based index. Every formula has a null linked
  version and the declared number of installed records, whose version is `version-` plus a
  five-digit zero-based index.
- `installed-version-total` uses the same formula and version construction. It emits
  `fullFormulae` formulae of `versionsPerFullFormula` records followed by one formula of
  `finalFormulaVersions` records.
- `oversize-canonical-casks` emits no formulae and `caskCount` indexed casks. Every installed
  version is `installedVersionText` repeated until it has `installedVersionBytes` UTF-8 bytes.

Generated identity and installed-version indices are strictly increasing in unsigned UTF-8
order. Generated booleans and other cask/formula fields retain their golden values. These
recipes deliberately avoid storing tens of megabytes or a million-node document in Git while
still producing identical boundary inputs in each implementation.
