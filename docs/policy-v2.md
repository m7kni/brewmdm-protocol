---
kind: reference
reader: integrator
---

# Effective policy v2

This document defines the immutable, language-neutral effective-policy v2
protocol. It does not authenticate an HTTP request, issue a policy, authorize
an installation, persist a key, resolve Homebrew names, or perform a Homebrew
operation.

The schema IDs are `urn:brewmdm:protocol:effective-policy:v2`,
`urn:brewmdm:protocol:policy-trust-bootstrap:v2`, and
`urn:brewmdm:protocol:policy-trust-transition:v2`. All objects are closed. The
normative resource limits are exclusively in
[`schema/effective-policy-limits.v1.json`](https://github.com/m7kni/brewmdm-protocol/blob/main/schema/effective-policy-limits.v1.json).

## Deliberate v2 identity change

V2 is a breaking replacement for the v0.4 effective-policy contract. Its
`instanceId` is the control-plane instance identity UUID and replaces
`organizationId` one-for-one in every signed frame that previously carried the
organization identity. The replacement applies to effective-policy,
policy-trust-bootstrap, and policy-trust-transition. The frozen
device-enrollment authentication preimage has no organization-identity frame;
it is not changed by this policy-contract revision.

The frame sequence, framing, and signed-frame count are unchanged. Consumers
must use the v2 schema IDs, protocol revision, vectors, and generated APIs; a
v1 policy vector path is not exported from the v1.0.0 package. The historical
v0.4.0 release remains immutable compatibility evidence for exact-commit
consumers.

## Ingress and canonical payload

An implementation applies the applicable limits from the limits schema before
decoding untrusted bytes. It rejects a BOM, malformed UTF-8, unpaired
surrogates, duplicate decoded member names, escaped object member names,
non-canonical integer spellings (signs, leading zeros, fractions and exponents),
and values that exceed the configured structural limits.

`payload` is a number-free subset containing objects, arrays, strings and
admission strings. It is valid only after closed-schema and semantic validation.
Its canonical UTF-8 bytes use RFC 8785 member ordering with no insignificant
whitespace, retain array order, use ordinary JSON escaping, and perform no
Unicode normalization. Strings are written as RFC 8785 strings: quotation mark
and reverse solidus are escaped, the five C0 controls with short escapes use
them, the other C0 controls use lowercase six-character escapes, and every
other scalar (DEL, C1 controls, line and paragraph separators, non-BMP text) is
literal UTF-8. The `canonicalQuoting` cases in
`vectors/valid/effective-policy-v2.json` pin these bytes for every language. `canonicalPayloadSha256` and
`canonicalPayloadLength` are recomputed rather than trusted from received
values.

Revisions and timestamps use the schema's safe-integer contract and are framed
as unsigned integers in the signed envelope.

## Effective-policy envelope

The envelope binds an instance and device. Its signature set is non-empty,
strictly ascending and unique by epoch; every entry signs the same bytes.
`signingKeyEpoch` is the highest/current epoch and its signature is mandatory.
A recipient that has accepted a later transition does not authorize an old-only
bundle. A bundle cannot introduce a trust root.

The effective-policy signature frames, in order, are its domain, protocol
revision, instance UUID, device UUID, baseline revision, effective revision,
signing-key epoch, issued-at timestamp, canonical payload digest, and canonical
payload length. There are no trailing bytes. Key and signature encoding rules
are defined by the schema and vectors.

`vectors/valid/effective-policy-v2.json` holds literal non-production signed
bytes and signatures.

## Payload and evaluator

`formulae` and `casks` are separate policy domains. Package identities are
server/agent-resolved canonical Homebrew tap plus token values; nullable
inventory tap identity is never accepted here. The schema is authoritative for
identity grammar and resource limits.

Every `allowed`, `required` and `prohibited` array is bytewise UTF-8 sorted and
duplicate-free. `open` requires an empty `allowed` collection. An empty
allowlist intentionally denies all. A payload is invalid if an identity is both
required and prohibited, or if a required identity is denied by its admission
rule.

The pure evaluator accepts a kind, a resolved identity, and an explicit local
path flag. It returns presence/admission facts only. It always denies a local
path, then prohibited identities, then non-allowed identities, before reporting
required/present state. It receives dependencies as separate resolved inputs and
never resolves aliases, renames, taps, dependencies, versions or Homebrew
operations; it never removes software.

## Trust bootstrap

Bootstrap is an enrollment or approved re-enrollment trust-reset ceremony, not
an ordinary session fetch. The caller supplies and compares the expected
instance, device, active device-key fingerprint, device authority version,
canonical HTTPS origin and policy epoch. The protocol does not authenticate a
device session or authorize bootstrap issuance. A valid bootstrap self-signature
demonstrates possession of the distributed policy root; the caller-bound
enrollment/re-enrollment ceremony authorizes initially pinning it. Go's
`VerifyPolicyTrustBootstrapSignatureV2` checks the signature only: the caller
must separately compare every expected enrollment coordinate, including origin.
TypeScript likewise separates context validation from signature verification;
Swift's bootstrap verifier performs both.

`canonicalOrigin` means the one explicitly locally provisioned agent API
enrollment origin, retained in the immutable signed enrollment binding. It is
not the browser console origin or an instance-identity substitute. Compare exact
canonical bytes; do not normalize a response mismatch, derive authority from
Host/forwarded headers or a response URL, redirect transport, or accept either
of two origins. Configuration may select DeviceOrigin when present and
PublicOrigin otherwise, but selects exactly one independently persisted agent
origin before issuance; that is not a verification fallback.

The browser approval origin is a distinct, explicitly provisioned LOCAL trust
input (`approvalOrigin`), not a bootstrap field or alternate policy authority.
The existing enrollment `verificationUri` stays on that trusted browser origin
(PublicOrigin at the producer), with the exact literal `/activate-device` path
and exactly one `code` query item bound to the claim. Reject encoded path
substitutions, trailing or extra segments, duplicate or extra query items,
userinfo, fragments and arbitrary same-origin paths. Never learn approval trust
from the response. API and approval origins may be equal in non-split deployments.

A newly selected API origin does not rewrite old entitlements, bindings, issued
transport or digests. Old bootstrap context mismatches refuse, including before
first bootstrap; an ordinary/reminted session is not recovery authority. This
makes no claim of revoking old sessions or already-pinned policy trust. Moving
an old agent requires an explicitly approved fresh enrollment ceremony, not
silent origin migration, alias acceptance or root reset.

The bootstrap signature frame sequence is its domain, protocol revision,
instance UUID, device UUID, active device-key fingerprint, device-authority
version, canonical HTTPS origin, policy-key epoch, policy-root public key, and
policy-root fingerprint. Canonical origin and fingerprint validation are defined
by the schema and vectors.

## Trust transition and local state

A transition starts from an already pinned root. The pinned trust tuple is the
exact instance, device, policy-key epoch, root public key and root fingerprint.
It binds the instance, current epoch/fingerprint, successor epoch/root/
fingerprint, and its schema revision. It is valid only when the successor state
and both signatures validate against the caller-pinned state. Endpoint time does
not expire a valid transition or last-known-good policy.

The root signature and new-key proof use distinct domain separators. Their frame
sequences bind the v2 instance identity. The exact bytes are defined by the
valid vector and generated conformance implementations.

The native consumer stores the pinned trust tuple, highest epoch, highest
baseline and effective revisions, exact authenticated envelope digest,
canonical payload digest and verified payload bytes in one atomic durable
record. Baseline and effective revisions are independent namespaces. Each
advances monotonically in its own space, and a distinct effective artifact has a
higher effective revision. Equal coordinates are idempotent only for
byte-identical authenticated envelope and payload; otherwise they are
equivocation. Missing, corrupt or atomically inconsistent state fails closed for
package mutation while retaining fixed diagnostics/remediation.

The valid vector declares the pre-transition and post-transition trust tuples.
The invalid vector defines portable operation-oriented negatives for semantic
policy, ingress, substitutions, rollback, equivocation and local-trust failure.
