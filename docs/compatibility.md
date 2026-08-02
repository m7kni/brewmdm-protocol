# Compatibility policy

Protocol semantic versions describe releases of this repository, not releases of any BrewMDM
control plane or endpoint.

- A patch release may correct documentation, tools, tests, or validation bugs only when the
  accepted wire set and canonical bytes do not change.
- A minor release may add backward-compatible schemas or generated APIs. Every value valid
  under an existing schema remains valid, and its canonical bytes and digest remain identical.
- A major release is required for a removal, meaning change, accepted-wire narrowing,
  canonical-byte change, digest change, schema-ID reassignment, or incompatible generated API.

These rules apply to `0.x` releases. A pre-1.0 version is not permission for a silent breaking
change.

Each schema ID is immutable. The v1 IDs are:

- `urn:brewmdm:protocol:homebrew-inventory-content:v1`
- `urn:brewmdm:protocol:homebrew-inventory-metadata:v1`
- `urn:brewmdm:protocol:homebrew-inventory-snapshot:v1`

A changed wire or canonicalization contract receives a new schema ID. Existing IDs must never
be reassigned to revised semantics. The hash revision
`brewmdm.homebrew-inventory-content/v1` is likewise immutable; any content change that can alter
canonical bytes or digest identity requires a new hash revision.

Consumers must reject unknown required schema or hash revisions. They may preserve an unknown
optional member only when the applicable schema explicitly permits it; the v1 schemas are
strict and permit none. Implementations must not silently normalize Unicode, sort semantic
arrays, repair relationships, or reinterpret a newer value as v1.

For the v0.1.0 release line, BrewMDM consumers pin the protocol by the full Git commit object ID.
A tag or release is discovery metadata, not dependency authority. Compatibility claims cover
the checked-in schemas, limits, vectors, canonicalization rules, and generated conformance APIs
at that immutable object.
