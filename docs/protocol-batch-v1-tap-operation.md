# Protocol batch v1: non-root tap operation

Status: terms frozen 2026-08-13 for BrewMDM Wave 25. The wire schema described
here is proposed, not cut. No schema, generated binding, strict decoder, vector,
or consumer pin changes in this batch until both SHA-pinned consumers can move
green in one lockstep cut.

This document freezes the execution and privilege boundary needed to add a tap.
It covers the operation, its immutable targeting and result receipt, and Git
remote connection trust. It names the volatile credential-handoff seam but
deliberately does not design or implement it.

## 1. Frozen names and scope

The operation is `tap-add`. It is represented by the proposed
`tapOperationRequest` and `tapOperationOffer` records, with schema IDs
`urn:brewmdm:protocol:tap-operation-request:v1` and
`urn:brewmdm:protocol:tap-operation-offer:v1`.

The request's operation-specific object is `tap`. It contains exactly:

- `name`: the same canonical tap identity accepted by the existing
  `allowedTaps` policy term;
- `gitRemoteURL`: the canonical public HTTPS Git remote defined in §4;
- `connectionTrust`: fixed to `https-system-pki-same-origin/v1`; and
- `credentialHandoff`: fixed to `none`.

`tap distribution` means authoring one immutable `tap-add` request and freezing
its endpoint target snapshot. `result receipt` means the existing
`operationResult` / `operationResultReceipt` chain, retained durably by the
control plane. Neither term means policy authority: the endpoint still applies
the selected effective policy, including `allowedTaps`, before launch.

`credentialHandoff` is the named seam for a future private-tap decision. `none`
means that the operation carries, resolves and injects no credential. No other
value is authorised by this freeze. Adding a value requires a later protocol
and privilege review; this document does not decide how an endpoint-secret
delivery would be selected, bound, injected or torn down.

## 2. Execution and privilege boundary

The endpoint submits `tap-add` to the existing containment coordinator. The
coordinator, and only the coordinator, may construct and launch the Homebrew tap
mutation. It passes the tap name and public Git remote as distinct arguments to
the executable; it does not use a shell or a caller-supplied command string.

Execution is non-root. The root helper is not contacted and gains no method,
command execution, Homebrew mutation, Mach service or other authority. No new
daemon-to-helper channel or privilege transition is permitted. A consumer that
cannot route the operation through the existing containment coordinator must
refuse it before launch.

The operation reuses the existing operation acknowledgement, start, bounded
output, containment report, result, failure and journal records. A successful
result therefore still requires durable containment evidence and a post-state
digest. Raw Git or Homebrew output is never a receipt.

Tap v1 uses a `not-captured` output manifest. Its chunk list is empty, its
aggregate digest is the existing empty-payload digest, and its redaction and
truncation values are zero/false. Diagnostics belong in closed containment and
failure evidence; tap execution does not create a raw Git-output channel.

The endpoint checks the selected effective policy immediately before launch. A
non-empty `allowedTaps` list that omits `tap.name` refuses the operation. An
absent or empty list remains unrestricted, exactly as already frozen; this
operation does not alter that policy meaning.

## 3. Targeting and receipt binding

Authoring requires the existing `operations.create` authority. Targets are
either an explicit duplicate-free device set or one explicit immutable static
group revision. A moving current group is not a target coordinate.

The control plane resolves group membership in the authoring transaction and
freezes the resulting endpoints into the existing
`operationTargetSnapshot`. Each target retains its endpoint key and authority
binding plus its selected effective-policy identity. Group-originated requests
also retain group ID, revision, name snapshot, membership digest and membership
count as provenance. Delivery never resolves the group again.

Every request, offer and downstream record uses one operation UUID. The offer
copies the request's complete `tap` object and binds one target entry, policy
identity, delivery-attempt UUID and offer digest. Unequal reuse of an authoring
idempotency key, operation UUID, delivery-attempt UUID or accepted result is a
conflict, never a replacement.

The control plane accepts a result only from the authenticated endpoint named
by the frozen target, for the bound delivery attempt and offer. It verifies the
existing result record and its referenced containment report, persists the
canonical result and generated receipt, and terminalises only that target.
Exact replay returns the first receipt. A result from an untargeted endpoint,
an unequal replay, or a result without the bound containment evidence is
refused.

## 4. Git remote connection trust

`gitRemoteURL` is canonical only when all of the following are true:

- the scheme is `https` and the authority is an ASCII DNS name;
- user information, an explicit port, query, fragment and empty path are absent;
- the path has no empty, dot, dot-dot, backslash or percent-encoded segment;
  and
- parsing and serialising the URL returns the identical text.

Every TLS connection is verified against the operating system trust store for
the URL's exact DNS name. Certificate or hostname verification cannot be
disabled. Redirects are permitted only when every hop remains HTTPS and has the
same scheme, DNS name and effective port as the authored URL. The endpoint
refuses cross-origin redirects, downgrade redirects, non-HTTP Git transports,
local paths, IP-literal authorities and alternate trust roots.

The public operation disables interactive authentication and Git credential
helper lookup. The URL cannot contain a username, password or token, and
`credentialHandoff: none` prevents a control-plane or endpoint implementation
from silently treating ambient credentials as part of the public path. A
remote that requests authentication fails closed; it does not prompt, consult
the user's configuration, or persist authentication state.

The request binds the authored canonical URL. The endpoint verifies that the
configured tap remote after success is byte-identical to it before emitting a
successful result. Transport authentication does not make repository content
immutable; the result's post-state and containment evidence bind what this
operation actually changed.

## 5. Proposed additive schema

The future cut adds `schema/tap-operation.v1.schema.json` and
`schema/tap-operation-limits.v1.json`. The limits file is the sole source for
every new ingress, string and collection bound. This terms freeze assigns no
numeric value outside that future file.

`tapOperationRequest` mirrors `operationRequest` field-for-field, replacing
`operation` and `target` with the required `tap` object:

```text
schemaId, protocolVersion, operationId, tap,
targetSnapshotDigest, creator, createdAt
```

`tapOperationOffer` mirrors `operationOffer` field-for-field, with the same
replacement:

```text
schemaId, protocolVersion, operationId, deliveryAttemptId, requestDigest,
targetBinding, tap, policyIdentity, offeredAt, leaseExpiresAt, offerDigest
```

Both are closed objects. `tap` is a closed object containing the four fields in
§1. Request and offer use the existing UUID, creator, digest, target-binding,
policy-identity and safe-integer definitions by reference; they do not copy
their bounds. The offer digest is computed over the offer without its
`offerDigest` member, following the existing operation rule.

Only these two new records are needed. The existing target snapshot,
acknowledgement, start, output, result, failure and journal record families are
reused unchanged. The containment-report vocabulary is additively widened with
operation `tap-add` and target kind `tap`; `targetIdentity` carries the canonical
tap name. Existing operation/target-kind pairs retain their meanings. The
state-digest and containment semantics are not weakened for tap execution.

## 6. Deliberate exclusions and cut boundary

This freeze does not authorise private-tap authentication, a credential value,
credential selection, environment binding, Git credential helper, file,
standard-input or argument handoff, credential rotation semantics, endpoint
execution code, a root-helper change, a new Mach service, a new privilege path,
automatic untap, policy mutation, or backwards compatibility.

The protocol cut is parked at: add the proposed schema and limits file,
regenerate Go, Swift and TypeScript, add strict decoders and positive/negative
vectors, then repin both consumers in the same delivery. The macOS consumer
must implement comprehension rather than merely compile: it must decode the
new request and offer, enforce §2 and §4, and reuse the complete downstream
operation chain. Until that lockstep can finish green, these terms remain the
authority and no wire payload claims either proposed schema ID.

Consumer disposition for this terms-only freeze:

- control-plane: authors canonical public tap operations, freezes exact target
  snapshots and persists typed result receipts against these terms;
- macOS-agent: frozen for the next endpoint lane and unchanged here;
- TypeScript console: no wire consumer or console entry point is added here.
