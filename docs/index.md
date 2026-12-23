# BrewMDM Protocol

The BrewMDM Protocol repository is the language-neutral compatibility boundary
between the control plane and endpoint implementations. It defines the wire
contracts they exchange: JSON Schema 2020-12 documents, normative resource
limits, canonical-byte and proof rules, fixed conformance vectors, and
deterministically generated Go, Swift, and TypeScript bindings.

The protocol describes data and verification. It does not grant application
authority. Tenant membership, session and recovery policy, persistence,
replay admission, approvals, key custody, deployment, and operation scheduling
belong to the consuming implementations.

## Start here

- [Repository boundary](architecture.md) explains what this repository owns
  and where the implementation boundary lies.
- [Compatibility policy](compatibility.md) defines the revision and consumer
  rules.
- [Canonicalization and validation](canonicalization.md) defines the byte,
  structural, semantic, and digest contract for inventory and device ingress.
- [Device lifecycle v1](device-lifecycle-v1.md), [Operation v1](operation-v1.md),
  [Effective policy v2](policy-v2.md), and [Policy application acknowledgement
  v1](policy-application-acknowledgement-v1.md) describe the durable protocol
  families.
- [Managed script policy and result (GitHub)][managed-script-reference] defines the
  signed-policy and data-only result boundary for enrolled devices.
- [Managed script execution contexts (GitHub)][managed-script-contexts] defines the
  successor's signed contexts.
- [Homebrew mirror artefact admission grant v1 (GitHub)][homebrew-mirror-artefact-admission-grant]
  defines the signed, expiring offline mirror admission grant contract.
- [Release and supply-chain procedure (GitHub)](https://github.com/m7kni/brewmdm-protocol/blob/main/RELEASING.md) describes how an exact
  revision becomes a consumable release.

[managed-script-reference]: https://github.com/m7kni/brewmdm-protocol/blob/1aaa97154fdb048a8f894eaeec463e392fc4ee3d/docs/protocol-batch-2026-12-06-managed-scripts.md
[managed-script-contexts]: https://github.com/m7kni/brewmdm-protocol/blob/main/docs/protocol-batch-2026-12-10-managed-script-contexts.md
[homebrew-mirror-artefact-admission-grant]: https://github.com/m7kni/brewmdm-protocol/blob/main/docs/protocol-batch-2026-12-13-homebrew-mirror-artefact-admission-grant.md

## Role and consumers

Start with `schema/` at the revision your consumer pins. A schema's `$id`
identifies the schema document. Where the wire record carries its own
`schemaId`, `protocolVersion` or message discriminator, read those from the
record definition, not from the package release number or the schema file
name. For example, `operation.v1.schema.json` collects several record shapes;
an operation offer carries `urn:brewmdm:protocol:operation-offer:v1`, not the
ID of the collecting schema.

Read the applicable versioned `*-limits` sources for numeric resource bounds;
prose and presentation dimensions do not set additional limits. The fixed data
under `vectors/` covers accepted and rejected cases, including literal signed
bytes where a proof contract requires them. Strict semantic decoders and
validators live alongside the generated bindings. Generated code is a consumer
surface, not a second definition of the wire format.

The control plane, shared agent core and endpoint agents consume these
contracts. To find the applicable revision, start at the consumer's own
manifest and dependency resolution, not the protocol repository's current
head. See [pinning a consumer](compatibility.md#pinning-a-consumer) for the pin and
integrity rules.

The protocol can describe a signed policy, an authenticated proof, or an
operation receipt without deciding whether a caller is allowed to issue it,
whether a replay is admissible, or how the result is stored.

## Immutable revisions

Protocol revisions are immutable once consumed. A schema ID is assigned to a
specific wire meaning and cannot be reassigned to revised semantics. A change
that alters accepted wire values, field meaning, units, nullability,
canonical bytes, a digest, or a proof frame requires a new schema identity and
an explicit consumer disposition. Historical commits and release artifacts
remain valid for consumers pinned to those exact revisions; they do not gain
later fields or message families by implication.

Release semantic versions describe this repository, not a control-plane or
endpoint release. A patch release is limited to changes that leave the wire
set and canonical bytes unchanged. A minor release may add backward-compatible
schemas and generated APIs. A major release is required for removal, narrowed
acceptance, canonical-byte or digest changes, schema-ID reassignment, or an
incompatible generated API. See [Compatibility policy](compatibility.md) for
the complete rule set.

## Compatibility and validation

The released contracts are closed by default. Consumers reject unknown
required revisions and unknown object members unless a future schema explicitly
permits them. Strict byte-oriented decoders validate untrusted input before
constructing an unrestricted data model: they enforce the applicable byte,
depth, node, and string limits, reject malformed UTF-8 and duplicate decoded
member names, and then apply schema and semantic validation.

Validation never repairs a message. It does not normalize Unicode, reorder
semantic arrays, replace an invalid relationship, or reinterpret a newer
value as an older revision. A schema-valid value can still fail a protocol
semantic or digest rule, so those checks are part of conformance as well.

## Canonical bytes and proofs

The inventory content contract uses a number-free subset of RFC 8785 JSON
Canonicalization Scheme. Object members are emitted in the defined order,
array order is retained, and Unicode is not normalized. The SHA-256 digest is
computed over exactly those canonical UTF-8 bytes and encoded as unpadded
base64url. Metadata is excluded from that content digest; a snapshot must
match a fresh digest of its validated content.

Signed protocol families use their own documented, domain-separated framing.
Where the contract calls for P-256 proofs, public keys and low-S ES256
signatures have fixed encodings and lengths, and the signed fields include
the registered proof context. The vectors contain literal bytes and genuine
signatures so implementations prove substitution resistance rather than only
structural validity. [Canonicalization and validation](canonicalization.md)
and the family-specific reference pages are normative companions to the
schemas.

## Lifecycle, operations, and policy

Device enrollment and authentication establish the initial proof context;
device lifecycle v1 adds key rotation, owner-approved re-enrollment, public
receipts, and replacement sessions. The protocol freezes proof registrations,
message discriminators, framing, and strict ingress behavior. It does not
choose the tenant or persist replay state.

Operation v1 is a closed remote-delivery vocabulary for typed Homebrew
operations. Requests, offers, acknowledgements, output summaries, results,
failure paths, and local journal records are bound by immutable operation,
delivery-attempt, offer, and digest values. Output is represented by the
closed summary contract rather than raw execution text, and the authoritative
limits remain in the limits sources.

Effective policy v2 is an instance- and device-bound signed envelope around a
number-free canonical payload. Its pure evaluator returns presence and
admission facts; it does not resolve names, launch operations, or remove
software. Bootstrap is an enrollment or approved re-enrollment trust ceremony,
while transition advances an already pinned policy root monotonically. Policy
application acknowledgement is a separate endpoint report: `applied`,
`refused`, and `failed` are wire outcomes, while absence projects to
`unknown` and never to `failed`.

## Releases and change workflow

Consumers pin the full Git commit object ID and retain package integrity. Tags
and release pages are discovery metadata, not dependency authority. A release
captures the generated bindings, TypeScript package artifact, release archive,
and checksum manifest from that exact revision; the release procedure records
the required read-back checks.

The source-to-consumer order is intentional: freeze the protocol description,
change schemas and limits, regenerate all bindings, update handwritten strict
decoders, update vectors and conformance checks, then prepare the release.
Documentation is part of the release archive. Even when no bindings change,
follow the [release procedure](https://github.com/m7kni/brewmdm-protocol/blob/main/RELEASING.md#refreshing-the-archive-checksum)
to refresh and verify the archive checksum before landing.

## Working reference

Use the durable pages in the navigation for current contracts. The
`protocol-batch-*.md` files record frozen design work and are intentionally not
part of the default navigation; the issue archive is likewise not a published
reference page. They are useful for repository maintenance and provenance,
but a consumer should follow the schema, limits, vectors, generated bindings,
and durable reference pages for the contract at an immutable revision.
