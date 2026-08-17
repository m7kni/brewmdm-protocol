# Protocol batch — Homebrew mirror coordinates, 2026-08-17

## Status and revision boundary

This document freezes Cut 1 for BMC-0009.01. The cut adds exactly one standalone protocol record:
`homebrew-mirror-configuration:v1`. It carries the two customer-operated mirror coordinates and the
closed fail-closed terms needed to use them. It does not add mirror content, policy authority,
credentials, or an open-ended environment-variable bag.

The document is the design freeze, not the protocol cut. No payload may claim the schema ID until the
schema, limits, generated Go, Swift and TypeScript bindings, strict decoders, conformance vectors,
release archive, and full protocol gate land in one immutable revision. The control plane and macOS
agent then repin that exact revision in lockstep.

## 1. Exact record

`schema/homebrew-mirror-configuration.v1.schema.json` defines a closed object with exactly these
required members, in addition to rejecting duplicate members in every strict decoder:

| Member | Frozen value or meaning |
|---|---|
| `schemaId` | Exact constant `urn:brewmdm:protocol:homebrew-mirror-configuration:v1` |
| `protocolVersion` | Exact constant `1` |
| `apiBaseURL` | Exact base URL supplied to Homebrew for package API documents |
| `artifactBaseURL` | Exact base/prefix URL supplied to Homebrew for OCI manifests and bottle blobs |
| `packageKind` | Exact constant `formula`, reusing the protocol's existing package-kind term |
| `artifactDomainNoFallback` | Exact constant `true` |
| `publicAPIFallback` | Exact constant `forbidden` |
| `publicEgress` | Exact constant `forbidden` |
| `sourceBuildFallback` | Exact constant `forbidden` |

There are no optional members and no nullable members. An absent coordinate, an unknown member, a
different constant, or a duplicate member invalidates the whole record. In particular, the record
has no cask mode and cannot be weakened by omitting one of the fallback terms.

An illustrative conforming record is:

```json
{
  "schemaId": "urn:brewmdm:protocol:homebrew-mirror-configuration:v1",
  "protocolVersion": 1,
  "apiBaseURL": "https://mirror.example.test/homebrew/api",
  "artifactBaseURL": "https://mirror.example.test/homebrew/v2",
  "packageKind": "formula",
  "artifactDomainNoFallback": true,
  "publicAPIFallback": "forbidden",
  "publicEgress": "forbidden",
  "sourceBuildFallback": "forbidden"
}
```

The example fixes shape, not an operator hostname. `.test` is fixture-only and is never a runtime
default.

## 2. Coordinate grammar and exactness

Both coordinates are canonical ASCII absolute HTTPS URLs. Each URL has an authority and may have an
explicit port and a path prefix, so customer-operated mirrors on internal DNS names, IP literals, or
non-default TLS ports remain representable. User information, passwords, query strings, fragments,
percent escapes, backslashes, empty path segments, dot segments, dot-dot segments, and a trailing
slash are forbidden. Parsing and serialising a coordinate must return the identical text. TLS uses
the operating-system trust store for the exact host or IP address; certificate and hostname
verification cannot be disabled.

The path is a base prefix, not a complete object name. `apiBaseURL` is the base below which Homebrew
requests its API documents. `artifactBaseURL` is the prefix to which Homebrew appends OCI v2 paths.
An artifact prefix may already end in `/v2`; current Homebrew avoids adding a second `/v2`. The value
is never a URL template and contains no substitution token. There is deliberately no registry host,
OCI repository, manifest path, blob path, formula name, version, platform, architecture, or digest
field: Homebrew derives and appends those path components.

The exact validated string is retained and passed through. Consumers do not trim a slash, add or
remove `/v2`, rewrite a host, infer a repository, or otherwise normalise either coordinate.

## 3. Exact Homebrew mapping and the API fallback trap

The endpoint maps the record to current Homebrew behavior exactly as follows:

| Protocol term | Homebrew or boundary effect |
|---|---|
| `apiBaseURL` | Set `HOMEBREW_API_DOMAIN` to the exact coordinate bytes |
| `artifactBaseURL` | Set `HOMEBREW_ARTIFACT_DOMAIN` to the exact coordinate bytes |
| `artifactDomainNoFallback: true` | Set `HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK=1` |
| `publicAPIFallback: forbidden` | Deny Homebrew's automatic retry of its public default API at the operation/network boundary |
| `publicEgress: forbidden` | Permit package-operation egress only to the exact configured API and artifact origins; deny public/default and cross-origin destinations |
| `sourceBuildFallback: forbidden` | Permit bottle use only; a missing or unusable bottle is terminal and never becomes a source build |

`HOMEBREW_ARTIFACT_DOMAIN` is a base/prefix. It is not a URL template and is not a registry plus a
separate repository. An implementation that synthesises either representation does not implement
this contract.

Homebrew has native artifact no-fallback behavior, represented by
`artifactDomainNoFallback: true`. Its custom API-domain failure behavior is different: a failed
custom API request automatically retries Homebrew's public default API domain. There is no native API
no-fallback environment switch in this contract. In particular, consumers must not invent or claim
an `HOMEBREW_API_DOMAIN_NO_FALLBACK` setting.

Therefore `publicAPIFallback: forbidden` and `publicEgress: forbidden` are independently load-bearing.
Before launching a package operation, the endpoint must establish an operation/network boundary that
allows only the exact configured mirror origins and denies the public default and cross-origin
redirect destinations. If it cannot establish that boundary, it refuses before launch. A local 404,
connection failure, invalid signed API document, missing OCI manifest, missing blob, checksum
mismatch, or JWS failure is terminal; none may reach a public API, public artifact host, alternate
origin, or source-build path.

These members are closed safety declarations, not user-selectable modes. No consumer may project a
less restrictive value, silently ignore one, or treat an unsupported value as a default.

## 4. Formula-only and legal controls

`packageKind: formula`, together with `sourceBuildFallback: forbidden`, means the complete
materialisation and endpoint operation is formula-bottle-only. A cask request, or a mixed request
containing a cask, is refused atomically before any materialisation or endpoint launch. It never
partially succeeds for the formula subset.

The mirror changes location only. The customer-operated mirror stores and serves these upstream
objects byte-for-byte:

- upstream package API documents, including their JWS representation;
- OCI manifests; and
- bottle blobs.

Neither BrewMDM tooling nor the customer mirror may repackage, rebuild, re-sign, strip, regenerate,
or otherwise modify those objects. Upstream JWS and formula bottle checksum verification remain the
trust authority. Formula-declared licence metadata is preserved with the upstream API material and
is exposed by the product so the customer can audit what it holds; it is not copied into or modified
by this coordinate record.

The customer operates the mirror inside its own network. BrewMDM ships coordination tooling and does
not host, prefill, hold, or serve bottle bytes. Product documentation must state that the customer is
the mirror operator and holds any licence obligations arising from the content it caches. These are
consumer and documentation obligations even though they are deliberately not extra coordinate
fields.

## 5. Bounds, schema, and conformance

`schema/homebrew-mirror-configuration-limits.v1.json` is the sole numeric source for this record. It
contains `formatVersion`, `protocolVersion`, `ingressBytes`, `nestingDepth`, `aggregateJsonNodes`,
`apiBaseURLUTF8Bytes`, and `artifactBaseURLUTF8Bytes`. The ingress, depth, node, and URL values are
mechanically equal to the corresponding established fixed-record and canonical-URL bounds in
`schema/tap-operation-limits.v1.json`; the batch introduces no new product sizing decision. The two
URL keys remain distinct so neither consumer can accidentally enforce one coordinate's bound on both
without conformance evidence.

The schema applies its representable structural and string constraints from that limits file. The
Go, Swift and TypeScript strict decoders additionally enforce raw ingress size, nesting depth,
aggregate JSON nodes, duplicate-member refusal, exact object members, UTF-8 byte bounds, the complete
URL grammar, and exact parse/serialise stability.

Valid shared vectors cover distinct API and artifact paths, an artifact prefix already ending in
`/v2`, an internal DNS name with an explicit TLS port, and exact round-trip preservation. Invalid
vectors cover every missing or unknown member; every non-frozen constant; cask or mixed scope;
template coordinates; credentials; non-HTTPS schemes; query or fragment text; percent escapes;
backslashes; empty, dot, and dot-dot path segments; trailing slashes; non-canonical serialisation;
and both URL byte bounds. Every invalid vector must be observed failing in all three languages.

Protocol conformance proves record comprehension and refusal. Consumer behavior tests separately
prove exact environment mapping, public API fallback denial at the real operation/network boundary,
no cross-origin egress, bottle-only execution, and atomic cask refusal; a mock or schema-only test is
not evidence for those behaviors.

## 6. Consumer dispositions

- **Go/control-plane.** The cut adds the generated type and strict decoder. The BMC-0009.01 consumer
  lane must author and retain only validated records, use the two exact coordinates for the
  customer-operated materialisation contract, preserve and expose upstream formula licence metadata,
  and refuse cask or mixed requests atomically.
- **Swift/macOS-agent.** The cut adds the generated type and strict decoder. The BMC-0009.01 endpoint
  lane must read every member, apply the exact mapping in section 3 in an operation-scoped
  environment, establish the independent egress boundary before launch, and refuse if bottle-only
  execution cannot be guaranteed.
- **TypeScript.** The cut adds the generated type and strict decoder only. It adds no console
  authoring form, presentation, or server projection.

The coordinated repin initially proves generated consumer compilation and protocol conformance only.
It does not prove that either implementation repository reads the record. BMC-0009.01 is incomplete
until producer and endpoint behavior tests prove the dispositions above against production paths.

## 7. Hash and revision consequences

The new record introduces one schema identity,
`urn:brewmdm:protocol:homebrew-mirror-configuration:v1`, at protocol version 1. It has no
`hashRevision` member: its immutable protocol revision is the commit SHA both consumers pin. The
existing `brewmdm.brew-configuration/v1` hash revision and its closed scalar setting vocabulary are
unchanged; mirror URLs do not become generic Brew settings.

The new schema and limits file change the binding-source fingerprint and generate matching Go, Swift
and TypeScript models, schema identifiers, constants, and strict decoders. Package exports,
conformance vectors, and release-archive membership change with them. `pnpm release:prepare` refreshes
the v1.0.0 archive and `release/v1.0.0/SHA256SUMS` before the full protocol gate.

Because this repository is immutable per revision, Cut 1 produces one new commit SHA. The control
plane and macOS agent must both pin that exact SHA, with hidden and case-insensitive old-SHA searches
proving no stale pin remains, before the shared-contract cut is complete.

## 8. Deliberate exclusions

This batch adds no effective-policy member, signature, signing purpose, authority document, endpoint
log, diagnostics surface, operation record, OCI object record, object manifest, licence record,
credential, secret, token, selector, mirror lifecycle, retention or eviction policy, capacity value,
observability event, recovery command, offline export/import format, endpoint presentation, or
deployment behavior.

It adds no URL template, OCI repository field, arbitrary environment variable, API no-fallback
switch, source URL, cask mode, hosted-mirror mode, or BrewMDM-prefilled content mode. Those omissions
are part of the contract, not deferred optional members.
