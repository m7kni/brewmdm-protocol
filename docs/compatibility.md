# Compatibility policy

Protocol semantic versions describe releases of this repository, not releases
of any BrewMDM control plane or endpoint.

- A patch release may correct documentation, tools, tests, or validation bugs
  only when the accepted wire set and canonical bytes do not change.
- A minor release may add backward-compatible schemas or generated APIs. Every
  value valid under an existing schema remains valid, and its canonical bytes
  and digest remain identical.
- A major release is required for a removal, meaning change, accepted-wire
  narrowing, canonical-byte change, digest change, schema-ID reassignment, or
  incompatible generated API.

Each schema ID is immutable. The current schema IDs through v1.0.0 are:

- `urn:brewmdm:protocol:homebrew-inventory-content:v1`
- `urn:brewmdm:protocol:homebrew-inventory-metadata:v1`
- `urn:brewmdm:protocol:homebrew-inventory-snapshot:v1`
- `urn:brewmdm:protocol:device-enrollment:v1`
- `urn:brewmdm:protocol:device-authentication:v1`
- `urn:brewmdm:protocol:device-lifecycle:v1`
- `urn:brewmdm:protocol:effective-policy:v2`
- `urn:brewmdm:protocol:policy-trust-bootstrap:v2`
- `urn:brewmdm:protocol:policy-trust-transition:v2`

A changed wire or canonicalization contract receives a new schema ID. Existing
IDs must never be reassigned to revised semantics. The inventory hash revision
`brewmdm.homebrew-inventory-content/v1` is likewise immutable; any content
change that can alter canonical bytes or digest identity requires a new hash
revision.

For device authentication, the complete `(proof kind, method, route)` tuple is
registered and frozen. The only tuples are
`(enrollment-key-possession, POST, /agent/v1/enrollment/complete)` and
`(device-session, POST, /agent/v1/authentication/session)`. Proof kind, method,
and route cannot be independently recombined. A different tuple, challenge,
identifier, timestamp, or body digest must not be treated as the same proof.

The enrollment sequence is also frozen: claim creation supplies the first
pre-approval `enrollment-key-possession` challenge; the endpoint proves that
key before owner approval; after approval, claim consumption supplies a fresh
challenge whose second proof completes enrollment. Reversing, skipping, or
reusing either proof is not compatible v1 behavior.

The shared valid vectors define the exact framed signed bytes and digest for
each tuple and give each a distinct genuine low-S ES256 signature. TypeScript
and Swift must positively verify each signature and reject substitution of any
signed field, including a coherent proof-kind/route substitution in either
direction. Structural P-256 validation alone is not signature verification.

Consumers must reject unknown required schema, hash, or proof revisions. They
may preserve an unknown optional member only when the applicable schema
explicitly permits it; the v1 schemas are strict and permit none.
Implementations must not silently normalize Unicode, sort semantic arrays,
repair relationships, or reinterpret a newer value as v1.

Enrollment and authentication wire ingress is byte-oriented. Implementations
must enforce the applicable normative limit from the schema before decoding,
then reject a BOM, malformed UTF-8, unpaired surrogates, malformed JSON,
duplicate member names after escape decoding, unknown fields, invalid transport
values, and non-registered proof tuples. An API accepting an already-parsed
value is not a conforming raw-wire decoder.

For the v1.0.0 release line, BrewMDM consumers pin the protocol by the full Git
commit object ID. A tag or release is discovery metadata, not dependency
authority. Compatibility claims cover the checked-in schemas, limits, vectors,
canonicalization rules, generated TypeScript, Swift, and Go conformance APIs, and
package exports at that immutable object.

The v0.1.0 inventory-only line remains compatible for consumers which pin its
exact historical commit and artifact. It does not gain the v0.2.0 device
enrollment or authentication surface by implication.

The v0.2.0 line remains immutable for enrollment and authentication consumers.
It does not gain v0.3.0 lifecycle messages, proof registrations or exports by
implication. The v0.3.0 line remains immutable for lifecycle consumers and does
not gain later policy schemas, trust roots, verifiers or evaluators by
implication. Lifecycle v1 compatibility is defined by
[`device-lifecycle-v1.md`](device-lifecycle-v1.md); tenant authority, replay,
storage and key custody remain implementation responsibilities.

The v0.4.0 line remains immutable for effective-policy v1 consumers. Version
1.0.0 deliberately replaces that contract with instance-bound effective-policy
v2. Effective-policy v2 compatibility is defined by
[`policy-v2.md`](policy-v2.md). Its bootstrap self-signature proves root
possession only; accepting a new root remains caller-bound enrollment/
re-enrollment authority. Policy activation, signing-key custody, tenant
authorization, persistence and local atomic storage remain implementation
responsibilities.
