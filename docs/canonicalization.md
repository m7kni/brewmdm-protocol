---
kind: reference
reader: integrator
---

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

- `hashRevision`: `brewmdm.homebrew-inventory-content/v1.2`
- `sourceFormat`: `homebrew-info-json-v2`

Each formula requires `license` and `licenseTruncated`. A non-null `license` is at most 255
UTF-8 bytes. When `licenseTruncated` is `true`, `license` must be null.

When upgrading a producer from an earlier inventory hash revision, emit both fields for each
formula, use the current `hashRevision` and recompute the snapshot's `contentHash`. The current
decoder rejects earlier revisions and formulae missing either field.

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

## Inventory v2 reconciliation

In Homebrew inventory v2, every outdated formula or cask must match an installed record of the
same identity and kind. An installed record is marked `outdated` exactly when that match exists.
The outdated record's installed versions and `pinned` value must match the installed record. For a
pinned formula, its `pinnedVersion` must be one of its installed versions. For a cask, the
`pinnedVersion` values must match. The snapshot's `collectedAt` uses the timestamp format described
in [Validated data model](#validated-data-model).

Before repinning a producer or consumer to this revision, correct any orphaned outdated entries or
formula pins that do not name an installed version. The strict readers reject those snapshots.

## Device inventory timestamps and identifiers

Device facts timestamps, custom attribute definition and value timestamps, `date-time` attribute
values and Homebrew dependency edge timestamps use a calendar-valid RFC 3339 date and time. Use
uppercase `T` and either uppercase `Z` or a numeric `+HH:MM` or `-HH:MM` offset. Seconds are
required and range from `00` to `59`; leap seconds are rejected. A fractional second is optional
and uses a dot followed by one or more digits. For timestamp comparisons, the readers retain the
first nine fractional digits and discard the rest. The `observedAt` and `indexExpiresAt` values of
the Ubuntu security update observation in device facts v5 are narrower: whole seconds with `Z`
only. A device fact's `lastBootAt` and a configuration profile's `installedAt`, when present, cannot
be later than `collectedAt`.

Custom attribute definitions and values use a `definitionId` with the RFC UUID variant: the first
hexadecimal digit in the fourth group is `8`, `9`, `a` or `b`, in either case. The version digit
has no additional restriction.

Before repinning, update producers to use these timestamp and identifier formats. Strict readers
reject malformed timestamps and identifiers outside the RFC UUID variant.

## Device enrollment and authentication v1

`schema/device-enrollment.v1.schema.json` and
`schema/device-authentication.v1.schema.json` define closed JSON transport messages. Their
shared non-schema limits are frozen in `schema/device-authentication-limits.v1.json`. A
conforming byte-ingress implementation must enforce the 16,384-byte enrollment limit or the
8,192-byte authentication limit before JSON decoding. It must also stop before descending into
container depth 9 or accepting aggregate JSON node 4,097. Device depth and node counting use the
same rules defined above: the root container has depth 1, scalar values do not increase depth,
every value counts as one node, and member names do not. JSON Schema character counts are only a
necessary bound: device name, placement, verification URI, and registered route limits are UTF-8
byte counts.

Interactive enrollment uses a 32-byte claim secret, an eight-character uppercase Crockford
Base32 locator, a proposed device name of 1 through 128 UTF-8 bytes, and an optional placement
of 1 through 256 UTF-8 bytes. The locator alphabet is `0-9A-HJKMNP-TV-Z`; it excludes `I`, `L`,
`O`, and `U`. The locator locates a claim and never authenticates or consumes one. Claim and
session secrets are returned as plaintext only in their defined one-time response and are not
signed-envelope fields. A verification URI is `https://` plus at least one subsequent byte; no
code point may be `U+0000` through `U+0020` or `U+007F` through `U+009F`.

The interactive sequence is fixed: initiation returns the claim secret/code plus a
server-issued pre-approval `enrollment-key-possession` challenge; the agent proves that key;
the owner approves; secret-authenticated claim consumption returns a fresh
`claim-consumption-challenge`; and the final proof atomically creates device/key authority and
the initial session. `expiresAt` is the claim lifetime, while `challengeExpiresAt` is the
server-owned lifetime of each enrollment proof. Created and consumption-challenge responses
carry the reserved DeviceId/keyId and the complete signed-envelope fields. Raw credentials are
never persistence or audit fields.

### Device JSON ingress

Device transport decoders are byte-oriented. They enforce the 16,384-byte enrollment or
8,192-byte authentication maximum before decoding, then reject malformed UTF-8, a leading BOM,
unpaired Unicode surrogates (including escaped surrogates), malformed JSON, and duplicate object
member names at every depth. Duplicate comparison occurs after JSON escape decoding, so `name`
and `\u006eame` collide. Only after this preflight may an implementation construct a JSON data
model and apply the closed message schema, UTF-8 field bounds, canonical encoding, P-256,
timestamp, and exact proof-registration rules. APIs accepting already-parsed values are not raw
wire-ingress decoders.

All JSON binary values use the RFC 4648 URL-safe alphabet without `=` padding. Decoders must
reject padding, the standard `+` and `/` alphabet, whitespace, ignored characters, impossible
lengths, non-zero unused pad bits, and any spelling that does not round-trip byte-for-byte to
the same unpadded text. A 32-byte challenge, credential, or digest is exactly 43 characters; a
65-byte public key is 87; and a 64-byte signature is 86.

Public keys are exactly the 65-byte SEC1/X9.63 uncompressed P-256 form `0x04 || X[32] || Y[32]`.
Compressed points, hybrid points, infinity, and coordinates not on P-256 are invalid.
Signatures are exactly 64-byte IEEE-P1363 `r[32] || s[32]`, never ASN.1 DER. Both components
are unsigned big-endian integers in `1...n-1`, where:

- `n = ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551`
- the accepted low-S maximum is
  `7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`

Receivers reject high-S signatures. A Swift signer normalizes a valid high-S signature before
transmission by replacing `s` with `n-s`; it never repairs an invalid `r` or `s`.

### Signed bytes

Device proof signs protocol-owned binary bytes with ES256/SHA-256. It never signs transport
JSON. The domain is the 29 ASCII bytes `brewmdm.device-authentication`; version is the single
byte `0x01`. Every field, including fixed-size fields, is preceded by a two-byte unsigned
big-endian length. There are exactly twelve frames in this order, and trailing bytes are
invalid:

| Frame | Value bytes | Bound or exact size |
| --- | --- | --- |
| 1 | domain | exactly 29 ASCII bytes |
| 2 | protocol version | exactly one byte, `0x01` |
| 3 | proof kind | ASCII `enrollment-key-possession` or `device-session` |
| 4 | raw server challenge | exactly 32 bytes |
| 5 | challenge UUID | exactly 16 network-order bytes |
| 6 | DeviceId UUID | exactly 16 network-order bytes |
| 7 | keyId UUID | exactly 16 network-order bytes |
| 8 | HTTP method | 1 through 16 uppercase ASCII `A-Z` bytes |
| 9 | registered route template | 1 through 128 ASCII bytes |
| 10 | PostgreSQL-issued time | exactly eight-byte unsigned big-endian Unix seconds |
| 11 | PostgreSQL expiry time | exactly eight-byte unsigned big-endian Unix seconds |
| 12 | unsigned request-body SHA-256 | exactly 32 bytes |

UUID JSON spellings are lowercase canonical `8-4-4-4-12` hexadecimal. Signed bytes remove the
hyphens and carry the resulting 16 bytes in displayed hexadecimal order. Unix seconds are in
`0...253402300799`, and expiry must be strictly greater than issue time. PostgreSQL supplies
both times; a client only echoes them. Proof freshness is the half-open server interval
`issuedAt <= serverNow < expiresAt`, so equality at expiry fails closed.

The method is the intended uppercase method, not caller-preserved casing. The route is the
registered template identifier, not a concrete request URL, query string, absolute URI, or
percent-decoded alternative. Its grammar is `/` followed by lowercase ASCII letters, digits,
`.`, `_`, `~`, `/`, `{`, `}`, or `-`. The body digest is SHA-256 over the exact unsigned request
payload bytes, up to 65,536 bytes; an empty body uses SHA-256 of zero bytes. Method, route,
timestamps, and digest are checked against server-held challenge state rather than accepted as
client-selected authority.

The strict `proof-submission` carries the raw canonical challenge alongside its challenge,
device and key identifiers, body digest and signature. The server hashes that submitted challenge
and compares it to transaction-locked digest state before reconstructing these signed frames; raw
challenge bytes are never stored.

The v1 proof-kind and route registrations are exact:

- `enrollment-key-possession` signs `POST /agent/v1/enrollment/complete`.
- `device-session` signs `POST /agent/v1/authentication/session`.

`vectors/valid/device-authentication-v1.json` contains hand-derived literal bytes shared by the
TypeScript and Swift implementations. Its public key is a fixed, deliberately insecure test-only
key; no private or production credential is stored. Each enrollment/authentication envelope has
a distinct genuine low-S ES256 signature, a literal signed-byte SHA-256 digest, and all twelve
decoded frame values for independent audit. Both runtimes positively verify the signatures and
prove that method, route, body, and either direction of proof-kind substitution fail verification.
The paired invalid vector file covers strict encodings, raw ingress, SEC1 and P1363 structure,
truncated/trailing/ambiguous frames, substitution of every proof-kind/challenge/identity/request/
time field, exact component boundaries, and expiry equality.

The `device-session` JSON message transports a newly issued 32-byte bearer credential only.
Enrollment completion receipt and idempotency replay state are application/persistence
semantics and are deliberately outside this v1 protocol codec.
