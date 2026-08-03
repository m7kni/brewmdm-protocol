# Effective policy v1

This document defines only the immutable, language-neutral effective-policy v1
protocol. It does not authenticate an HTTP request, issue a policy, authorize a
tenant, persist a key, resolve Homebrew names, or perform a Homebrew operation.

The additive schema IDs are `urn:brewmdm:protocol:effective-policy:v1`,
`urn:brewmdm:protocol:policy-trust-bootstrap:v1`, and
`urn:brewmdm:protocol:policy-trust-transition:v1`. All objects are closed; the
resource limits in `schema/effective-policy-limits.v1.json` are normative.

## Ingress and canonical payload

An effective-policy raw wire is at most 1,048,576 UTF-8 bytes, inclusive. A
decoder measures the limit before UTF-8 or JSON decoding, then rejects a BOM,
malformed UTF-8, an unpaired surrogate, duplicate decoded member names,
container depth above eight, or aggregate JSON nodes above 4,096. The root
container has depth one; every value, including an empty container, counts as
one node; member names do not. Exactly 1,048,576 bytes and 4,096 nodes are
permitted when all other validation passes.

`payload` is a number-free subset containing only objects, arrays, strings and
admission strings. It is valid only after closed-schema and semantic validation.
Its canonical UTF-8 bytes use RFC 8785 member ordering with no insignificant
whitespace, retain array order, use ordinary JSON escaping, and perform no
Unicode normalization. Canonical payload bytes are also at most 1,048,576.
`canonicalPayloadSha256` is SHA-256 of precisely those bytes, unpadded RFC 4648
URL-safe base64 encoded; `canonicalPayloadLength` is their unsigned byte length.
Both are recomputed, never trusted from received values.

JSON/API revisions and timestamps are non-negative JavaScript-safe integers
(`0...9007199254740991`). Signed frames encode them as eight-byte unsigned
big-endian integers.

## Effective-policy envelope

The envelope binds one organization and device. Its signature set is non-empty,
strictly ascending and unique by `epoch`; every entry signs the same bytes.
`signingKeyEpoch` is the highest/current epoch and its signature is mandatory.
A recipient that has accepted a later transition does not authorize an old-only
bundle. A bundle cannot introduce a trust root.

Sign with ES256/SHA-256 over these ten two-byte unsigned-big-endian
length-prefixed frames. The version frame is the single byte `01`.

1. ASCII `brewmdm.effective-policy`
2. protocol version
3. organization UUID as 16 displayed-hex-order bytes
4. device UUID as 16 displayed-hex-order bytes
5. baseline revision as uint64
6. effective revision as uint64
7. signing-key epoch as uint64
8. issued-at Unix seconds as uint64
9. 32-byte canonical payload SHA-256
10. canonical payload length as uint64

There are no trailing bytes. Public keys are uncompressed 65-byte P-256
SEC1/X9.63 values and signatures are 64-byte IEEE-P1363 `r || s` values,
base64url encoded. Receivers reject DER, compressed, infinity, off-curve and
high-S forms. `vectors/valid/effective-policy-v1.json` holds literal
non-production signed bytes and signatures.

## Payload and evaluator

`formulae` and `casks` are separate policy domains. Every package identity is
one ASCII `owner/repository/token` string. `owner` is one through 39 lowercase
ASCII letters, digits or hyphens and begins with a letter or digit;
`repository` is one through 99 with the same grammar; `token` is one through
128 lowercase ASCII letters, digits, `+`, `@`, `.`, `_` or `-` and starts with a
letter or digit. The schema regex is authoritative. These are already
server/agent-resolved canonical Homebrew tap plus token values; nullable
inventory tap identity is never accepted here.

Every `allowed`, `required` and `prohibited` array is bytewise UTF-8 sorted and
duplicate-free. `open` requires `allowed: []`. `allowlist` with an empty list
is intentional deny-all. A payload is invalid if an identity is both required
and prohibited, or if a required identity is denied by its own admission rule.

The pure evaluator accepts a kind (`formula` or `cask`), a resolved identity,
and an explicit `isLocalPath` flag. It returns presence/admission facts only. It
always denies a local path, then prohibited identities, then non-allowed
identities, before reporting required/present state. It receives dependencies as
separate resolved inputs and never resolves aliases, renames, taps, dependencies,
versions or Homebrew operations; it never removes software.

## Trust bootstrap

Bootstrap is an enrollment or approved re-enrollment trust-reset ceremony, not
an ordinary session fetch. The caller supplies and compares expected organization,
device, active device-key fingerprint, device authority version, canonical HTTPS
origin and policy epoch. The protocol does not authenticate a device session or
authorize bootstrap issuance. A valid bootstrap self-signature demonstrates
possession of the distributed policy root; the caller-bound enrollment/re-enrollment
ceremony authorizes initially pinning it. Local trust loss is not a reason to
accept a later ordinary bootstrap.

Bootstrap signs these ten frames:

1. ASCII `brewmdm.policy-trust-bootstrap`
2. version byte `01`
3. organization UUID
4. device UUID
5. active device-key fingerprint (32 bytes)
6. device-authority version (uint64)
7. canonical HTTPS origin UTF-8
8. policy key epoch (uint64)
9. 65-byte policy-root public key
10. policy-root public-key SHA-256 fingerprint (32 bytes)

The canonical origin is lowercase ASCII `https://host` with an optional non-zero
decimal port. It has no path, query, fragment or credentials; an explicit `:443`
is invalid, not an alternate spelling, and an implementation rejects a port over
65,535. The fingerprint is SHA-256 of the raw 65-byte SEC1 key.

## Trust transition and local state

A transition starts from an already pinned root. The pinned trust tuple is the
exact organization, device, policy-key epoch, 65-byte root public key and
SHA-256 root fingerprint. It binds organization, current epoch/fingerprint,
exactly next epoch, next P-256 root/fingerprint, and
`brewmdm.policy-trust-transition/v1`. It is valid only when the next epoch is
current plus one, current values equal caller-pinned state, the next fingerprint
equals SHA-256 of the next public key, the next public key is distinct from the
current pinned root, and both signatures validate. Endpoint time does not expire
a valid transition or last-known-good policy.

`rootSignature` signs nine frames under `brewmdm.policy-trust-transition`;
`newKeyProof` signs the same following eight frames under the distinct domain
`brewmdm.policy-trust-transition-proof`, preventing authority substitution:

1. domain
2. version byte `01`
3. organization UUID
4. current key epoch (uint64)
5. current key fingerprint (32 bytes)
6. next key epoch (uint64)
7. next 65-byte root public key
8. next key fingerprint (32 bytes)
9. ASCII schema revision

After a transition every accepted bundle needs the new-epoch signature. An extra
valid old-epoch signature is compatibility evidence only and never authorizes an
old-only bundle. The server overlap period is not an endpoint clock expiry.

The native consumer stores the pinned trust tuple, highest epoch, highest
baseline and effective revisions, exact authenticated envelope digest, canonical
payload digest and verified payload bytes in one atomic durable record. Baseline
and effective revisions are independent namespaces: their numeric values carry no
cross-space ordering rule. Each nevertheless advances monotonically in its own
space, and a distinct effective artifact has a higher effective revision. Lower
epoch or either lower revision fails. Equal coordinates are idempotent only for
byte-identical authenticated envelope and payload; otherwise they are
equivocation. Missing, corrupt or atomically inconsistent state fails closed for
package mutation while retaining fixed diagnostics/remediation.

The valid vector declares the pre-transition `pinnedTrust` and
`postTransitionTrust` tuples. The invalid vector includes explicit default-port,
root/fingerprint, successor/fingerprint, independent-revision, and
post-transition old-root-only negatives. A bundle carrying only an old-root
signature never authorizes after the successor tuple is pinned.

`vectors/invalid/effective-policy-v1.json` defines portable operation-oriented
negatives for semantic policy, ingress, substitutions, rollback, equivocation and
local-trust failure. Its generated raw cases define byte counts exactly.
