# Protocol batch — authenticated upgrade-safety reader capability, 2026-09-03

## Status and revision boundary

This document freezes BMP-0025 before any schema or binding change. It extends the existing
device-session proof ceremony so an endpoint can explicitly advertise that its effective-policy
reader implements the already-frozen upgrade-safety contract. The exact capability is
`upgrade-safety-reader/v1`.

This is an authenticated reader advertisement, not an installed-build mapping. Agent version,
compiled protocol revision, tolerant decoding, route presence, and
`version-locking-visibility/v1` are not evidence of upgrade-safety reader support.

## Carrier and compatibility

The authentication challenge candidate accepts one optional member, `readerCapabilities`, in
addition to `deviceId` and `keyId`. The member is a closed array of capability strings. In this
revision the only valid value is `upgrade-safety-reader/v1`. The proof submission does not repeat
the member: the candidate's exact bytes are already bound by the existing `bodyDigest` in the
device-signed proof envelope.

Absence is canonically equivalent to an empty array. This preserves authentication for existing
agents: an old reader can establish a device session but advertises no upgrade-safety capability
and must receive no capability-sensitive projection. A new reader sends the non-empty array in
the challenge candidate. Empty arrays are encoded by omission so there is one canonical
representation of the incapable state.

Non-empty arrays are sorted lexicographically by UTF-8 bytes and contain no duplicates. The
numeric maximum number of advertised reader capabilities lives only in
`schema/device-authentication-limits.v2.json`; this batch freezes it at 16 so the carrier can gain
future closed capability values without another wire-shape change. Unknown strings, unsorted
arrays, duplicates, explicit empty arrays, non-string values, and over-bound arrays are refused.

## Authentication binding

The challenge issuer hashes the exact UTF-8 candidate request bytes, including
`readerCapabilities` when present, into the existing `bodyDigest`. The server strictly decodes the
candidate before issuing the challenge and persists the decoded, sorted capability set on that
pending challenge. The returned challenge carries the exact digest; the client requires it to equal
the digest of the bytes it sent, then signs the existing proof envelope containing that digest.

After the proof succeeds, the server copies the pending challenge's capability set immutably onto
the newly issued session. It never rebuilds candidate JSON or updates an existing session or a
per-device capability row. Whitespace and object-member ordering therefore remain ordinary JSON
transport choices whose exact bytes are authenticated, not alternate inputs to a second
canonicalization step.

The proof signature format, domain, frame count, key custody, challenge lifetime, session token,
and all other device-authentication records remain unchanged. The capability list grants no
operation, mutation, privilege, signing, or process-interaction authority.

## Consumer dispositions

- Go/control-plane: strict decoding exposes the optional list on the challenge candidate only. The
  session service verifies the ordinary signed proof, copies the pending challenge's capability set
  to the issued session, and makes it available only after bearer authentication. Effective-policy
  selection uses that authenticated session value and includes its canonical digest in
  reusable-bundle lookup and storage.
- Swift/macOS-agent: the session client includes the capability in the challenge candidate, checks
  the returned challenge's fixed fields and `bodyDigest`, then signs the ordinary proof envelope.
  The server challenge is not server-signed. The policy reader advertises the value only once it
  actually decodes and enforces the frozen upgrade-safety payload.
- TypeScript: strict codecs and vectors carry the same contract for tooling and conformance. The
  console does not infer endpoint capability from any other record.
- Agent core: this batch adds no platform-neutral runtime API, but the immutable package is repinned
  before product consumers so its embedded protocol revision stays equal to their direct pin.
- Linux agent: reserved only. It has no package or reader and is not edited or treated as capable.

## Projection and activation boundary

An authenticated capability permits a capability-sensitive projection; it does not prove that any
deployed endpoint is currently advertising it. Unknown and incapable sessions continue receiving a
policy with no `upgradeSafety` member. Reusable policy bundle lookup and storage use both the
authenticated session's capability-set digest and the current effective-policy head revision. A
hit is valid only when both coordinates match; otherwise the service issues and signs the next
revision. This preserves empty to capable to empty transitions without serving an older projection
or refusing because an older matching-capability bundle is no longer the head.

The capability-set digest is SHA-256 over the existing unsigned 16-bit big-endian length-framed
sequence: first UTF-8 `brewmdm.reader-capabilities/v1`, then each capability's UTF-8 bytes in the
validated order. The empty-set value is therefore the digest of the single framed domain. The
digest is persisted and validated as a domain-separated coordinate, not used as authorization.

Capability state is immutable per session. Two simultaneously active bearer sessions for one
device may carry different sets and must select different projections. A retry using the same
idempotency key and identical proof returns the original receipt and its original session
capability. A changed proof conflicts, a changed candidate necessarily belongs to another
challenge, and a consumed challenge cannot mint a second session.

Source integration may land and stage may deploy while all installed agents remain incapable. Live
upgrade-safety emission, deferral, notification, deadline, and convergence proof requires a signed
agent package that advertises this capability and is outside this protocol cut.

## Strict ingress and vectors

Schema plus Go, Swift, and TypeScript strict decoders cover the optional member on the challenge
candidate. Conformance also covers the challenge candidate even though that small pre-challenge
record is not one of the top-level device-authentication response records. Valid vectors include an
incapable legacy exchange and a capable exchange. Invalid vectors cover explicit empty, unknown,
duplicate, unsorted, non-string, over-bound, and a candidate whose exact digest does not match the
returned challenge.

Schema validation alone is not acceptance. Every language reads the numeric maximum from the shared
limits file, applies the same closed vocabulary and canonical ordering, and preserves the existing
strict duplicate-key, UTF-8, nesting, aggregate-node, and ingress-byte checks.

## Exclusions and release consequences

This batch does not change upgrade-safety policy fields or state transitions, create a build-to-
capability table, infer support, activate emission for incapable readers, add a route or privilege
path, kill or inspect processes, dispatch a release, choose a rollback floor, or claim
installed-host behavior.

The document, schema, limit, vectors, generated constants, strict codecs, package artifact, and
release archive move together in one immutable protocol revision. `just release-prepare` refreshes
the package and release checksums after all released inputs are present. Both consumers are repinned
only after that contract-bearing revision lands.
