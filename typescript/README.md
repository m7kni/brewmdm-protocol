# `@brewmdm/protocol`

TypeScript bindings and the reference implementation for the BrewMDM v2.0.0
protocol surface. JSON Schema 2020-12 and the language-neutral rules in the
[`m7kni/brewmdm-protocol`](https://github.com/m7kni/brewmdm-protocol) repository are
authoritative.

The root export includes the v0.1 Homebrew inventory decoders, parsers,
canonicalization, snapshot, hash, and verification helpers, plus the device
authentication and lifecycle APIs:

- `buildDeviceAuthenticationSignedBytesV1` and
  `parseDeviceAuthenticationSignedBytesV1`
- `decodeDeviceEnrollmentTransportV1` and
  `decodeDeviceAuthenticationTransportV1`, with their transport result types
- `DeviceAuthenticationProofKindV1` and
  `DeviceAuthenticationSignedEnvelopeV1`
- `deviceAuthenticationDomainV1`, canonical base64url encode/decode, P-256
  public-key and low-S P1363-signature validation, freshness validation, and
  `verifyDeviceAuthenticationSignatureV1`
- `DeviceAuthenticationProtocolError`
- `buildDeviceLifecycleSignedBytesV1`,
  `parseDeviceLifecycleSignedBytesV1`, and
  `verifyDeviceLifecycleSignatureV1`
- `decodeDeviceKeyRotationTransportV1` and
  `decodeDeviceReEnrollmentTransportV1`
- `computeDeviceLifecycleKeyFingerprintV1`,
  `validateDeviceKeyRotationChallengePairV1`, and
  `isDeviceLifecycleProofFreshV1`
- byte-first effective-policy/bootstrap/transition decoders, canonical signed
  frames, low-S signature verifiers and policy-root fingerprinting
- pure effective-policy presence/admission evaluators and monotonic
  retry/rollback/equivocation validation

```ts
import {
  buildDeviceAuthenticationSignedBytesV1,
  type DeviceAuthenticationSignedEnvelopeV1,
} from "@brewmdm/protocol";

const envelope: DeviceAuthenticationSignedEnvelopeV1 = {
  protocolVersion: 1,
  proofKind: "device-session",
  challenge: "...",
  challengeId: "...",
  deviceId: "...",
  keyId: "...",
  method: "POST",
  registeredRoute: "/agent/v1/authentication/session",
  issuedAt: 1_785_753_600,
  expiresAt: 1_785_753_900,
  bodyDigest: "...",
};
const signedBytes = buildDeviceAuthenticationSignedBytesV1(envelope);
```

There are exactly two registered `(proof kind, method, route)` tuples:
`(enrollment-key-possession, POST, /agent/v1/enrollment/complete)` and
`(device-session, POST, /agent/v1/authentication/session)`. The APIs reject
cross-combinations. The signed bytes bind the tuple, challenge and IDs,
issuance/expiry, and body digest.

Enrollment uses two ordered `enrollment-key-possession` challenges. The first
is returned with claim creation and proves key possession before owner approval;
claim consumption returns a fresh post-approval challenge whose second proof
completes enrollment.

Use the byte-oriented decoders for all untrusted JSON. They enforce the
applicable normative ingress limit before decoding. Their strict
preflight rejects a BOM, malformed UTF-8, escaped or literal unpaired
surrogates, malformed JSON, and duplicate member names after JSON escape
decoding; closed transport validation then rejects unknown fields and invalid
or non-registered values. Parsed-value validators cannot prove those original
wire properties.

## Package exports and conformance vectors

The package exports only its root API and these fixed vector subpaths:

- `@brewmdm/protocol/vectors/homebrew-inventory-v1.json`
- `@brewmdm/protocol/vectors/operation-output-summary-v1.json`
- `@brewmdm/protocol/vectors/device-authentication-v1.json`
- `@brewmdm/protocol/vectors/device-authentication-invalid-v1.json`
- `@brewmdm/protocol/vectors/device-auth-duplicate-key.raw`
- `@brewmdm/protocol/vectors/device-enrollment-unpaired-surrogate.raw`
- `@brewmdm/protocol/vectors/device-lifecycle-v1.json`
- `@brewmdm/protocol/vectors/device-lifecycle-invalid-v1.json`
- `@brewmdm/protocol/vectors/device-lifecycle-duplicate-key.raw`
- `@brewmdm/protocol/vectors/device-lifecycle-unpaired-surrogate.raw`
- `@brewmdm/protocol/vectors/effective-policy-v2.json`
- `@brewmdm/protocol/vectors/effective-policy-invalid-v2.json`
- `@brewmdm/protocol/vectors/invalid-manifest.json`
- `@brewmdm/protocol/vectors/duplicate-content-key.raw`
- `@brewmdm/protocol/vectors/unpaired-surrogate.raw`

`device-authentication-v1.json` contains hand-derived framed bytes and digests,
a fixed test-only public key, and a distinct genuine low-S ES256 signature for
each proof tuple. TypeScript and Swift positively verify both signatures. Their
substitution checks show that every signed field, including either direction
of coherent proof-kind/route substitution, fails verification. The paired
invalid JSON and raw exports check strict ingress, P-256 key/signature,
envelope, duplicate-key, unpaired-surrogate, and field-substitution rejection.
Consumers must not rely on unexported package paths.

Consumers pin the v2.0.0 package artifact through the full release-commit URL
and lockfile integrity; no package registry version, branch, tag, or release
asset is dependency authority. The v0.1.0 artifact remains only for
inventory-only consumers pinned to its historical release commit. The v0.2.0
line remains available to consumers that need enrollment and authentication
without lifecycle v1; v0.3.0 remains the immutable lifecycle line without
effective-policy. v0.4.0 remains the immutable effective-policy v1 line.
