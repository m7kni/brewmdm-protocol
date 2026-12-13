# Protocol batch 2026-12-13: Homebrew mirror artefact admission grant

Status: frozen for run-20261213-1 (Cut 1 for `m7kni/brewmdm-control-plane#379`). Consumers:
control plane (`m7kni/brewmdm-control-plane#379`), agent core, macOS agent.

## 1. What changes and why

Protocol batch 2026-11-29 added the online offer request (`homebrew-mirror-artefact-offer-request:v1`)
and unsigned admission tuple (`homebrew-mirror-artefact-admission:v1`). The existing admission route
returns an empty `204 No Content`, so an endpoint has no cryptographically verifiable proof of
admission to carry into process launch or to re-verify offline against its pinned trust root.

This batch adds one signed, short-lived, domain-separated record:

- `homebrew-mirror-artefact-admission-grant:v1`: a flat, closed JSON object signed by the existing
  per-instance P-256 policy signing root (`policy_signing_roots` / `PolicyPinnedTrustV2`) over a
  23-frame binary preimage under the domain `brewmdm.homebrew-mirror-artefact-admission-grant`.

Reusing the existing per-instance policy signing root with strict domain separation avoids a second
key ceremony, requires no new trust-bootstrap messages, adds no root-helper change and uses no
Secure Enclave path. The existing `homebrew-mirror-artefact-offer-request:v1`,
`homebrew-mirror-artefact-admission:v1` and `homebrew-mirror-artefact-admission-limits.v1.json`
contracts remain untouched.

## 2. Record

```json
{
  "schemaId": "urn:brewmdm:protocol:homebrew-mirror-artefact-admission-grant:v1",
  "protocolVersion": 1,
  "grantId": "018f3f66-2bd9-7b70-8000-000000000701",
  "instanceId": "018f3f66-2bd9-7b70-8000-000000000001",
  "deviceId": "018f3f66-2bd9-7b70-8000-000000000002",
  "operationId": "018f3f66-2bd9-7b70-8000-000000000501",
  "deliveryAttemptId": "018f3f66-2bd9-7b70-8000-000000000502",
  "offerDigest": "Yq7eWLp1SAU4zy7d0PF7dwRjNRSc99V_9-V8OoPvl6o",
  "operation": "install",
  "materialisationJobId": "018f3f66-2bd9-7b70-8000-000000000601",
  "materialisationJobDigest": "E2Stb-2Wax_Bns6u3iRSNwatmKOUH0DAgE1pbFUEzrY",
  "assignmentId": "018f3f66-2bd9-7b70-8000-000000000101",
  "assignmentRevision": 42,
  "assignmentDigest": "e2baRlDYVfAiHXty7zd1GeQP4iRoNGr8ARalOGp_1Tg",
  "materialisationPlanId": "018f3f66-2bd9-7b70-8000-000000000201",
  "materialisationPlanDigest": "uQgbRg2H75v55-0A0c8Rj9N4FhVAYQ2EqWPyZ0lQF7M",
  "formulaName": "homebrew/core/wget",
  "bottleTag": "arm64_tahoe",
  "artefactSha256": "5438435829e5a1a620bc7daa006f6edc0c14ac4088d7bc8c3bc73027096a0963",
  "mirrorUrl": "https://10.20.30.40/homebrew/v2/homebrew/core/wget/blobs/sha256:5438435829e5a1a620bc7daa006f6edc0c14ac4088d7bc8c3bc73027096a0963",
  "signingKeyEpoch": 3,
  "issuedAt": 1765623600,
  "expiresAt": 1765623900,
  "signature": "16jfDGBFnOj6zv59iZSpd70ArS8tVMDVcTUDAx1XPZxIk3K8Bco2XXLTm5H_ZUN6HFOUjinVgcuEiXXAtXNp5Q"
}
```

Exactly these 24 non-null scalar members, in any wire order. No nested containers, null values or
unknown members are accepted.

### 2.1 Member grammar and semantics

| Member | Grammar |
| --- | --- |
| `schemaId` | constant `"urn:brewmdm:protocol:homebrew-mirror-artefact-admission-grant:v1"` |
| `protocolVersion` | constant `1`, canonical unsigned integer spelling |
| `grantId`, `instanceId`, `deviceId`, `operationId`, `deliveryAttemptId`, `materialisationJobId`, `assignmentId`, `materialisationPlanId` | lowercase canonical UUID (`36` UTF-8 bytes, `16` raw bytes) |
| `offerDigest`, `materialisationJobDigest`, `assignmentDigest`, `materialisationPlanDigest` | canonical unpadded base64url SHA-256 (`43` UTF-8 bytes, decodes to `32` bytes and re-encodes identically) |
| `operation` | closed enum `["install", "upgrade"]` |
| `assignmentRevision`, `signingKeyEpoch` | canonical unsigned integer `1` to `maximumSafeInteger` |
| `formulaName` | `^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$` (`<= formulaNameUTF8Bytes`) |
| `bottleTag` | `^[a-z0-9][a-z0-9_]{0,63}$` (`<= bottleTagUTF8Bytes`) |
| `artefactSha256` | `^[0-9a-f]{64}$` (`64` lowercase hexadecimal characters, `32` raw bytes) |
| `mirrorUrl` | canonical Cut 1 mirror URL with at least one path segment (`<= mirrorURLUTF8Bytes`) |
| `issuedAt` | canonical unsigned integer Unix seconds `0` to `maximumTimestampSeconds` |
| `expiresAt` | canonical unsigned integer Unix seconds `1` to `maximumTimestampSeconds`, with `issuedAt < expiresAt` and `expiresAt - issuedAt <= maximumLifetimeSeconds` |
| `signature` | canonical unpadded base64url low-S IEEE-P1363 P-256 signature (`86` UTF-8 bytes, `64` raw bytes `r[32] \|\| s[32]`, `1 <= r < n`, `1 <= s <= floor(n/2)`) |

Strict JSON ingress rules apply across Go, Swift and TypeScript before constructing a decoded
value: reject inputs exceeding `ingressBytes`, leading UTF-8 BOM, malformed UTF-8, nesting depth
above `nestingDepth`, aggregate JSON nodes above `grantAggregateJsonNodes`, duplicate member names,
escaped member names (for example `\u0067rantId`), non-canonical number spellings (fractions,
exponents, signs or leading zeroes such as `1.0`, `1e0`, `01` or `-0`), unpaired surrogates and
trailing tokens.

## 3. Bounds

`schema/homebrew-mirror-artefact-admission-grant-limits.v1.json` is the sole source of every
numeric bound for this contract:

| Key | Value | Why |
| --- | --- | --- |
| `formatVersion` | `1` | limits file format |
| `protocolVersion` | `1` | wire protocol version |
| `ingressBytes` | `8192` | matches mirror admission ingress; the maximum boundary grant is under 4 KiB |
| `nestingDepth` | `1` | one flat JSON object |
| `grantAggregateJsonNodes` | `25` | one root object and 24 scalar members |
| `signedFrames` | `23` | domain frame plus 22 non-signature members |
| `frameLengthBytes` | `2` | 2-byte big-endian unsigned frame length prefix |
| `maximumSafeInteger` | `9007199254740991` | ceiling for revisions and signing epochs |
| `maximumTimestampSeconds` | `253402300799` | Unix seconds ceiling (`9999-12-31T23:59:59Z`) |
| `maximumLifetimeSeconds` | `900` | hard 15-minute offline grant TTL cap matching BrewMDM's existing claim and grace bounds |
| `maximumClockSkewSeconds` | `60` | 1-minute future-issue clock skew allowance during offline verification |
| `uuidBytes` | `16` | binary UUID frame length |
| `uuidUTF8Bytes` | `36` | lowercase canonical UUID text length |
| `sha256Bytes` | `32` | binary SHA-256 frame length |
| `sha256Base64URLUTF8Bytes` | `43` | canonical unpadded base64url SHA-256 length |
| `artefactSHA256HexUTF8Bytes` | `64` | lowercase hexadecimal SHA-256 length |
| `operationUTF8Bytes` | `7` | UTF-8 byte length of `install` and `upgrade` |
| `formulaNameUTF8Bytes` | `229` | fully qualified formula identity ceiling |
| `bottleTagUTF8Bytes` | `64` | Homebrew bottle tag ceiling |
| `mirrorURLUTF8Bytes` | `2048` | Cut 1 mirror URL ceiling |
| `signatureBytes` | `64` | raw IEEE-P1363 P-256 signature length |
| `p1363SignatureTextBytes` | `86` | canonical unpadded base64url P1363 signature length |
| `unsignedIntegerFrameBytes` | `8` | big-endian `uint64` frame length |

Enforcing `maximumLifetimeSeconds` inside the decoder and preimage builder prevents a misconfigured
producer from minting a long-lived offline grant.

## 4. Signed binary preimage

Implementations never sign raw JSON. The signed bytes are the concatenation of 23 frames, each
preceded by a 2-byte big-endian unsigned length (`uint16`), with zero trailing bytes. The signature
is ES256 (ECDSA P-256 over SHA-256 of those framed bytes) encoded as a low-S 64-byte IEEE-P1363
signature in canonical unpadded base64url.

The domain constant is `"brewmdm.homebrew-mirror-artefact-admission-grant"` (`48` ASCII bytes).

| Frame | Field | Binary representation |
| --- | --- | --- |
| 1 | domain | `48` ASCII bytes `brewmdm.homebrew-mirror-artefact-admission-grant` |
| 2 | `protocolVersion` | `1` byte `0x01` |
| 3 | `grantId` | `16` network-order UUID bytes |
| 4 | `instanceId` | `16` network-order UUID bytes |
| 5 | `deviceId` | `16` network-order UUID bytes |
| 6 | `operationId` | `16` network-order UUID bytes |
| 7 | `deliveryAttemptId` | `16` network-order UUID bytes |
| 8 | `offerDigest` | `32` raw SHA-256 bytes |
| 9 | `operation` | ASCII `"install"` (`7` bytes) or `"upgrade"` (`7` bytes) |
| 10 | `materialisationJobId` | `16` network-order UUID bytes |
| 11 | `materialisationJobDigest` | `32` raw SHA-256 bytes |
| 12 | `assignmentId` | `16` network-order UUID bytes |
| 13 | `assignmentRevision` | `8`-byte unsigned big-endian `uint64` |
| 14 | `assignmentDigest` | `32` raw SHA-256 bytes |
| 15 | `materialisationPlanId` | `16` network-order UUID bytes |
| 16 | `materialisationPlanDigest` | `32` raw SHA-256 bytes |
| 17 | `formulaName` | UTF-8 bytes (`1` to `229`) |
| 18 | `bottleTag` | UTF-8 bytes (`1` to `64`) |
| 19 | `artefactSha256` | `32` raw SHA-256 bytes decoded from `64` lowercase hex characters |
| 20 | `mirrorUrl` | UTF-8 bytes (`1` to `2048`) |
| 21 | `signingKeyEpoch` | `8`-byte unsigned big-endian `uint64` |
| 22 | `issuedAt` | `8`-byte unsigned big-endian `uint64` |
| 23 | `expiresAt` | `8`-byte unsigned big-endian `uint64` |

The preimage builder validates all 23 signed fields (including `issuedAt < expiresAt` and
`expiresAt - issuedAt <= maximumLifetimeSeconds`) without requiring `signature` to be populated, so
producers can construct the exact preimage before signing while decoders, encoders and verifiers
always require a valid low-S P1363 `signature`.

## 5. Offline verification rules

When verifying a grant against a pinned policy trust root (`PolicyPinnedTrustV2` / trust context)
at an effective clock `nowUnixSeconds`, every condition below must hold or verification fails
closed:

1. The grant passes structural, grammar, lifetime (`issuedAt < expiresAt` and
   `expiresAt - issuedAt <= maximumLifetimeSeconds`) and low-S signature validation.
2. `nowUnixSeconds <= maximumTimestampSeconds`.
3. Half-open expiry: `nowUnixSeconds < expiresAt` (`nowUnixSeconds >= expiresAt` is expired).
4. Future-issue skew: `issuedAt <= nowUnixSeconds + maximumClockSkewSeconds` (checked without
   unsigned overflow).
5. Pinned trust integrity and binding: `grant.instanceId == pinned.instanceId`,
   `grant.deviceId == pinned.deviceId`, `grant.signingKeyEpoch == pinned.policyKeyEpoch`, and
   `SHA-256(pinned.policyRootPublicKey) == pinned.policyRootFingerprint`.
6. Cryptographic ES256 low-S P1363 verification of `grant.signature` over the 23-frame binary
   preimage under `pinned.policyRootPublicKey`.

Endpoints must supply a monotonic effective clock (`max(systemNow, highestObservedUnixSeconds)`)
and bind `assignmentId`, `assignmentRevision`, `assignmentDigest`, `materialisationPlanId`,
`materialisationPlanDigest`, `operation`, `formulaName`, `bottleTag`, `artefactSha256`,
`mirrorUrl` and the active operation tuple in their application verifier.

## 6. Hash and revision consequences

This batch adds one new schema identity (`urn:brewmdm:protocol:homebrew-mirror-artefact-admission-grant:v1`)
at protocol version `1` and one new signing domain (`brewmdm.homebrew-mirror-artefact-admission-grant`).
It modifies no existing schema, enum, digest input, signing frame or policy `hashRevision`.

The new schema, limits file, generator, Go, Swift and TypeScript bindings, vectors and package
exports refresh `artifacts/brewmdm-protocol-1.0.0.tgz` and `release/v1.0.0/SHA256SUMS` via
`just release-prepare`.

## 7. Consumer dispositions

- **Go (`brewmdm-control-plane`).** In scope via follow-on repin for `m7kni/brewmdm-control-plane#379`:
  mint signed grants using `BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1`, serve
  `POST /agent/v1/homebrew-mirror-artefact-admission-grants` alongside the existing `204` route for
  rolling deploys, and record grant audit columns.
- **Swift (`brewmdm-agent-core`).** In scope via follow-on repin and tag so compiled protocol
  revision checks match the pinned protocol SHA.
- **Swift (`brewmdm-macos-agent`).** In scope via follow-on repin for `m7kni/brewmdm-control-plane#379`:
  verify signed grants offline against `PolicyPinnedTrustV2` and a monotonic clock watermark in the
  admission gate and at the process-launch boundary.
- **TypeScript (`@brewmdm/protocol`).** Generated bindings, strict decoder, preimage builder,
  verifier and conformance vectors only. No console surface.
- **Linux (`brewmdm-linux-agent`).** Unaffected; compilation-only validation on repin.

## 8. Deliberately out

- New key ceremonies, trust-bootstrap message changes, root-helper changes or Secure Enclave paths.
- Local and scheduled formula installs while a customer mirror is assigned (still refused without an
  operation tuple, per batch 2026-11-29 section 8).
- Per-dependency bottle grants, casks and console UI surfaces.
