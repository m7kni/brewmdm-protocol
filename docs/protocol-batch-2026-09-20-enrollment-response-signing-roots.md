# Protocol batch 2026-09-20: enrollment response signing roots

Additive. One new schema-owned artifact, `schema/enrollment-response-signing-roots.v1.json`, and its
three generated bindings. No existing schema, binding, decoder or vector changes.

## What this supplies

The accepted BMP-0021 wire carries only integers: `trustedResponseSigningEpochs` on a prepare or
reconcile request, `signingKeyEpoch` on the response. The keys those integers name are package-side.
Nothing in the repository mapped an epoch to a key, and
`PreauthorisedEnrollmentProtocolV2.verifyResponse(publicKey:value:)` takes a caller-supplied public
key, so the endpoint had no package-authenticated trust root to verify an enrollment response
against. This batch is that trust root and nothing else.

The wire proposal assigns this artifact to implementation rather than to the wire:

> The dedicated enrollment-response P-256 verification keys remain separate from post-enrollment
> policy trust. A signed product package supplies epoch/public-key pins directly to the root helper;
> the server holds matching private signing authority under control-plane custody. An online response
> can never install or replace trust. Actual signer/key provisioning is not claimed by this design.

and

> No implementation or live proof exists for the dedicated response signer, signed-package key pins,
> monotonic helper trust store, response verifier, epoch-reference accounting, retirement operation,
> D6 persistence/audit, or real service/endpoint paths. Those are unproven implementation work, not
> an open wire choice.

A trust-root list is not a member of any wire object, so this introduces no route, frame, schema
member, limit, status code or response body.

## The exact record

```text
official.enrollmentResponse.active   [ { epoch, eligibility, publicKey }, ... ]
official.enrollmentResponse.overlap  [ { epoch, eligibility, publicKey }, ... ]
```

- `epoch` — integer, 1 through `maximumSafeInteger`. The wire names an integer epoch, so the pin set
  does too. This is where it differs from `endpoint-update-trust-roots.v1.json`, whose roots carry
  string ids.
- `eligibility` — `production` or `test-only`, the same vocabulary the update trust roots use, and
  aligned with `endpointUpdateVariant` so a test-variant signer can never authenticate a production
  response.
- `publicKey` — canonical unpadded base64url of an uncompressed SEC1 P-256 point of exactly
  `publicKeyBytes`, with the leading `0x04` checked and the encoding required to round-trip. Public
  points only. No private key material appears in this repository in any form.

## Bounds

No new numeric bound and no new limits file. The epoch ceiling and the point size are read from
`schema/device-authentication-limits.v2.json`, which already owns `maximumSafeInteger` and
`publicKeyBytes` for this protocol family and is what `PreauthorisedEnrollmentProtocolV2.maximumEpoch`
already derives from. The wire proposal requires exactly this: "no new unowned numeric limit is
invented".

## Monotonicity

The helper's durable store is a union that never replaces. The package supplies the set; the schema
supplies the invariants that make unioning it safe, enforced in the generator rather than documented:

- `active` holds at most one epoch per eligibility. Two would make "the active epoch for this
  variant" ambiguous, and the server's default-epoch transition selects on exactly that. This is the
  endpoint-update rule, deliberately not the `policy_signing_roots` single-active-across-everything
  rule, which is the shape A122-S1 blocked.
- Epochs are unique across `active` and `overlap` together, and so are public keys. One key per
  epoch, never one key across two epochs: a shared key would mean retiring an epoch retires nothing,
  which silently defeats the reference accounting the future retirement operation has to do.
- Within one eligibility, every `active` epoch is strictly greater than every `overlap` epoch. A
  retained predecessor that outranked the active pin would put itself first in the strictly
  decreasing declaration array — a downgrade built into the package rather than forced on the wire.
- The generated per-variant arrays are emitted strictly decreasing, which is the order
  `trustedResponseSigningEpochs` must be built in. That array is inside the device signature, so an
  order mistake is an authenticated one; emitting it sorted removes the chance to make it.

A pin demoted out of `active` moves into `overlap` and is never deleted. Retirement is parked, so
predecessors accumulate. That is the accepted bounded key-retention cost, not a defect: an absent
reference is the expected state in precisely the interval where an intact offline helper may still
trust only that epoch.

## What is deliberately absent

- **No lifecycle member.** No `expiresAt`, `retiredAt`, `status`, `revoked`, `source` or fetch
  locator. Each would be a way for something outside the signed package to change what the helper
  trusts, and the design says an online response can never install or replace trust. A `retired` flag
  is exactly the online-replaceable shape, and retirement is parked in any case.
- **No `forks` member**, which the endpoint-update file carries as an unvalidated, unused array.
  Carrying an unvalidated member into a dedicated trust-root file adds a surface with no consumer.
- **No key shared with any other root set.** The generator refuses a public point that also appears
  in `endpoint-update-trust-roots.v1.json`, so a release-signing key can never authenticate an
  enrollment disposition.
- **No signer is provisioned.** Both lists ship empty. Provisioning is a human release operation and
  is explicitly not claimed by the accepted design, so minting a pin here whose private half nobody
  holds would assert a provisioning that has not happened — and because retirement is parked, that
  dead pin could never be removed from any helper store that had already unioned it in. Empty is the
  fail-closed state: with no pin the helper can build no non-empty `trustedResponseSigningEpochs`, so
  it constructs no prepare request at all. This is the same posture as production promotion for the
  endpoint-update roots, which `docs/endpoint-update-trust-model.md` records as incomplete.

## Hash-revision consequences

This is a new revision of `brewmdm-protocol`. Neither consumer is repinned by anything in this repo.
`brewmdm-macos-agent` is the only consumer of the generated Swift; its pin is an ancestor of the
BMP-0021 cut, so BMA-0065 needs that repin regardless. The control plane consumes the Go package
only when BMC-0117 implements private signing custody; until a pin exists the package compiles to
four empty lists.

## Not in this batch

The root helper's durable store, its atomic write, the `prepareSign` structured operation, response
verification, the dedicated response signer, epoch-reference accounting, the retirement operation,
D6 persistence and audit, and real service paths. All of those are named implementation work on
BMA-0065 and BMC-0117.
