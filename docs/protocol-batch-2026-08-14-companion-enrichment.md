# Protocol batch — companion enrichment bounds and administrator contact, 2026-08-14

## Status and revision boundary

This document freezes one indivisible protocol revision. The revision carries exactly two contracts:

1. seven numeric bounds for the authorised companion-app enrichment asks; and
2. an optional administrator contact inside the signed effective-policy v2 payload.

Both implementation repositories repin this one revision once. The revision is not cut unless both
contracts, their refusal vectors, all generated Go, Swift and TypeScript bindings, the release
archive, and the full protocol gate are green together.

The revision is deliberately small. It exists to complete the protocol half of the four enrichment
asks whose only protocol surface is a bound, plus the one ask that genuinely needs a signed field,
so that macos-agent can implement all five without a further cut.

### What is deliberately not in this batch

- **Ask 2, progress on the operation summary.** No numeric bound applies to either candidate form.
  Whether a closed phase enum is warranted depends on whether Homebrew's categorical output actually
  distinguishes phases, which is an assessment against the endpoint, not a contract decision. If it
  does not, the indeterminate presentation is the final answer and the ask closes as
  not-implementable. Cutting an enum before that assessment would freeze a vocabulary nobody has
  shown exists.
- **Ask 4, compliance reason.** The reason vocabulary already exists as the closed `outcome` enum in
  `homebrew-containment-report.v1.schema.json` and the control plane already stores it. What is
  missing is widening the hand-produced containment receipt, which is a control-plane HTTP contract
  change in two repositories and not a change to this one.
- **Script authority for custom attributes.** Excluded by a recorded decision, not by omission:
  it is signed remote script execution on managed endpoints, and bundling it here would make one
  revision carry two unrelated risk profiles and hold these bounds behind a security review they do
  not need. It takes its own later cut, after its signature, replay and revocation model is
  approved.
- **Any tap credential member.** A standing binding forbids adding a credential value, optional
  member, placeholder, selector, ambient helper, keychain read or fallback to the tap contract or
  its consumers until a separate attended decision happens.
- **Any new record, XPC contract or wire document for the companion.** The daemon status seam is a
  local XPC data-transfer object inside macos-agent. It is not protocol and this revision does not
  make it protocol.

## 1. Companion app runtime bounds

`companion-app-runtime-limits.v1.json` gains seven keys. It is the only numeric source for each; no
schema, decoder, vector explanation or implementation source may duplicate the values.

| Key | Value | Ask | What it bounds |
|---|---|---|---|
| `operationHistoryEntryCount` | 100 | 1 | Entries retained in the bounded operation journal presented by the companion |
| `catalogueSnapshotCacheEntries` | 1 | 3 | Validated Owner catalogue responses the companion may cache |
| `catalogueSnapshotCacheMaxAgeSeconds` | 900 | 3 | Maximum age at which a cached catalogue response may still be presented |
| `installedVersionEntryCount` | 20000 | 6 | Installed-package version entries projected to the companion |
| `installedVersionStringBytes` | 256 | 6 | UTF-8 byte cap on a single installed version string |
| `statusTransitionEntryCount` | 100 | 7 | App-local retained status transitions |
| `statusTransitionTextBytes` | 512 | 7 | UTF-8 byte cap on a single retained transition's text |

The values are frozen from the inventory proposed on the enrichment task and carried unchanged.
They were proposed rather than frozen because nothing had committed to them; this document is that
commitment.

Three properties of the asks these bounds serve, stated here because a bound alone does not carry
them and an implementation reading only this table would lose them:

- **Ask 1's journal entries are presented under a daemon-minted opaque presentation identity.** The
  remote operation identifier already on the seam is an inconsistency with the standing rule against
  exposing journal and remote-operation identifiers, not a precedent to extend.
- **Ask 3's cached count must present itself as stale rather than as fact** whenever it is derived
  from a cached response rather than a fresh one. `catalogueSnapshotCacheMaxAgeSeconds` bounds how
  old that cache may be; it does not license presenting a stale count as current.
- **Ask 7's transitions are app-local and are never exposed on the XPC seam.**

**This revision proves the bounds exist, are identical in all three generated bindings, and are read
rather than restated. It proves nothing about enforcement**, because the enforcing code is in
macos-agent and does not exist yet.

## 2. Administrator contact in effective policy v2

### Placement, and why the signing path does not change

`administratorContact` is an **optional member of the signed `payload`**, alongside
`forbiddenLicences`, `forbiddenPackages` and `allowedTaps`. It is not an envelope field.

**The signed-frame count is unchanged and no signing or verification code changes.** The ten
effective-policy signature frames are its domain, protocol revision, instance UUID, device UUID,
baseline revision, effective revision, signing-key epoch, issued-at timestamp, canonical payload
digest and canonical payload length. The payload is bound into the signature through
`canonicalPayloadSha256`, so every payload member is signed without appearing as a frame.
`effectivePolicySignedFrames` stays 10.

This corrects the premise recorded against ask 5, which stated that the field "makes it a change to
`effectivePolicySignedFrames` and the policy-signing path, the highest-blast-radius surface in the
system". That is **wrong**, and it is worth keeping the correction rather than the bare fact: the
belief was reasonable — a signed field sounds like a signing change — and it is what kept ask 5 out
of an earlier batch. The frame sequence terminates at the payload digest, so payload members are
signed by construction and the signing path never sees them.

The security property the ask actually asked for is preserved exactly. An address the companion
shows a user is a social-engineering surface, so it must be authenticated. Membership of the signed
payload authenticates it under the same root, epoch, instance and device binding as the rest of the
policy, which is a stronger position than the unsigned diagnostics document and needs no new
authority.

### Shape

A closed object with one required member:

```json
"administratorContact": { "email": "it-support@example.com" }
```

The member is optional on the payload. Absent means the companion has no contact to show and ships
its existing degraded presentation, which is a correct state rather than a stopgap.

An object with a single member is deliberate in preference to a bare string. The natural growth of
this field is a second contact route — a portal URL or a telephone number — and a bare string named
`administratorContact` holding an email would have to be reshaped to accept one. An object accepts
it additively. Pre-v1 has no compatibility obligation that forbids the reshape; the object simply
avoids spending a revision on it.

`displayName`, a URL, a telephone number and any per-device override are **deliberately excluded**.
Each is attacker-useful free text presented to a user, none is required by the ask, and each can be
added additively later once something needs it.

### Grammar and bound

`administratorContactEmailUTF8Bytes` is 254, in `effective-policy-limits.v1.json`, and is the only
numeric source for the cap. The schema's `maxLength` and the bound are asserted equal, and all three
strict decoders apply the bound to UTF-8 bytes rather than to code units.

The grammar is a conservative ASCII subset rather than a permissive address parser: a local part of
ASCII alphanumerics and `._%+-` beginning with an alphanumeric, then `@`, then at least two
lowercase DNS labels. It rejects display names, angle brackets, comments, quoted local parts,
address literals, single-label hosts and trailing dots. A protocol field presented to a user is not
the place to accept the full grammar an address may legally take; a contact the Owner cannot express
in this subset is a reason to widen the grammar deliberately in a later revision, not a reason to
accept ambiguity now.

### Vectors

- `vectors/valid/effective-policy-policy-terms-v2.json` gains the member, so the payload decoder in
  all three languages is proven to accept and read it.
- `vectors/valid/effective-policy-v2.json` is **unchanged, byte for byte, including its signatures**.
  That is itself the evidence that the member is genuinely optional and that the canonical payload,
  digest, frames and signed bytes of an existing policy are untouched by this revision. Its test
  P-256 root is fixture-only and its private signing material was not retained, so a vector that
  could only be produced by re-signing would be a signal that the change was not additive.
- Six refusal cases enter the shared invalid corpus: an empty address, an uppercase domain, a
  single-label host, a trailing dot, an address carrying a display name, and an address that is
  grammatically valid but 256 bytes. The last is deliberately pattern-valid so it isolates the byte
  cap from the grammar rather than failing for two reasons at once.
- **The shared corpus is executed by Go alone**, so the corpus by itself proves one decoder. Swift
  and TypeScript each read the same six cases out of the corpus in their own suites, so a case added
  to the corpus is refused in three languages or the build is red. Each language additionally refuses
  an unknown member inside the object, which the corpus cannot express because its `validate-payload`
  runner decodes into a typed value and an unknown member is dropped before validation ever sees it.
- Go additionally asserts the canonical bytes begin with the member, since a canonicalizer that
  enumerates members — which the Go and Swift ones do — can omit a new member silently and produce a
  digest that disagrees with TypeScript's generic ordering. That is the cross-language divergence
  class a previous revision found in the tap remote decoders, and it is cheap to pin here.

## 3. Generation, consumers and revision consequences

The bindings for both contracts are regenerated exactly once, from the schema and limits files, into
Go, Swift and TypeScript. Generated files are never hand-edited. Package exports and release-archive
membership are updated and the release checksum manifest is prepared in the same revision, because a
documentation or vector change alone leaves the archive stale while the format and secret checks
still pass.

The control plane and macOS agent then pin the exact new commit. **For both contracts this proves
generated consumer compilation only.** No implementation repository reads the new bounds or the new
payload member yet: the companion enrichment work and the Owner-side authoring of an administrator
contact are separate, and neither is in this revision.

The revision is incomplete if either consumer retains the previous protocol SHA, if any hidden pin is
stale, if a refusal vector is not observed failing, or if the release archive does not describe the
exact committed tree.
