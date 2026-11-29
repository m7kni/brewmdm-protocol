# Protocol batch 2026-11-29: Homebrew mirror artefact admission

Status: frozen for run-20261128-2 (lane I1). Consumers: control plane (`brewmdm-control-plane#379`),
macOS agent (`brewmdm-macos-agent#284`).

## 1. What changes and why

The control plane already admits one remote formula operation against a verified customer-mirror
object (`POST /agent/v1/homebrew-mirror-artefact-admissions`, control-plane #232), and it already
delivers the endpoint's immutable mirror assignment and accepts its receipt and effective-state
reports (protocol batch 2026-08-18). The endpoint could not call admission: the admission body
needs the materialisation job tuple (job id and digest, bottle tag, artefact SHA-256, mirror URL),
and no record gave the endpoint that tuple. Its shape lived only in a control-plane Go struct.

This batch adds two strict records and two operation failure reasons:

1. `homebrew-mirror-artefact-offer-request` v1: the endpoint names the remote operation it holds
   (`operationId`, `deliveryAttemptId`, `offerDigest`) and its own Homebrew bottle tag, and asks
   the control plane for the admitted object.
2. `homebrew-mirror-artefact-admission` v1: the exact admission tuple. The control plane returns it
   from the offer request, and the endpoint posts the same record, unchanged, to the existing
   admission route. It is the protocol definition of the body #232 accepts, with the protocol's
   `schemaId` and `protocolVersion` envelope added.
3. `operation.v1` failure reasons `mirror-admission-refused` and `mirror-admission-unavailable`,
   both stage `prelaunch` only, so a refused or unreachable admission ends the operation with a
   named reason instead of a borrowed one.

This follows how established device-management agents fetch managed software: the server tells the
client which object it may install, where to fetch it and its digest; the client fetches from the
named distribution point only and reports a failure with its reason when it cannot.

## 2. Records

### 2.1 Offer request

```json
{
  "schemaId": "urn:brewmdm:protocol:homebrew-mirror-artefact-offer-request:v1",
  "protocolVersion": 1,
  "operationId": "018f3f66-2bd9-7b70-8000-000000000501",
  "deliveryAttemptId": "018f3f66-2bd9-7b70-8000-000000000502",
  "offerDigest": "Yq7eWLp1SAU4zy7d0PF7dwRjNRSc99V_9-V8OoPvl6o",
  "bottleTag": "arm64_tahoe"
}
```

Exactly these six members, in any order. No other member is accepted.

### 2.2 Admission

```json
{
  "schemaId": "urn:brewmdm:protocol:homebrew-mirror-artefact-admission:v1",
  "protocolVersion": 1,
  "operationId": "018f3f66-2bd9-7b70-8000-000000000501",
  "deliveryAttemptId": "018f3f66-2bd9-7b70-8000-000000000502",
  "offerDigest": "Yq7eWLp1SAU4zy7d0PF7dwRjNRSc99V_9-V8OoPvl6o",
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
  "mirrorUrl": "https://10.20.30.40/homebrew/v2/homebrew/core/wget/blobs/sha256:5438435829e5a1a620bc7daa006f6edc0c14ac4088d7bc8c3bc73027096a0963"
}
```

Exactly these sixteen members. The fourteen non-envelope members are the members control-plane #232
already validates, with the same names and meanings.

### 2.3 Member grammar

| Member | Grammar |
| --- | --- |
| `schemaId` | the record's constant |
| `protocolVersion` | constant `1`, canonical unsigned spelling |
| `operationId`, `deliveryAttemptId`, `materialisationJobId`, `assignmentId`, `materialisationPlanId` | lowercase canonical UUID, the assignment family's grammar |
| `offerDigest`, `materialisationJobDigest`, `assignmentDigest`, `materialisationPlanDigest` | canonical unpadded base64url SHA-256 (43 characters, decodes to 32 bytes, re-encodes to itself) |
| `assignmentRevision` | integer 1 to the maximum safe integer, canonical unsigned spelling |
| `formulaName` | the operation target reference identity grammar (`tap-owner/tap-repo/name`), the same grammar as `operation.v1` `reference.identity` |
| `bottleTag` | `^[a-z0-9][a-z0-9_]*$` |
| `artefactSha256` | 64 lowercase hexadecimal characters |
| `mirrorUrl` | a canonical Cut 1 mirror URL (the `homebrew-mirror-configuration` URL grammar and validator) that also has at least one path segment |

`formulaName` is the fully qualified identity the operation targets; admission compares it with the
operation's package identity, so a bare formula name is never admissible.

## 3. Bounds

`schema/homebrew-mirror-artefact-admission-limits.v1.json` is the only numeric source for these two
records:

| Key | Value | Why |
| --- | --- | --- |
| `formatVersion` | 1 | file format |
| `protocolVersion` | 1 | record version |
| `ingressBytes` | 8192 | the control plane's existing admission ingress; the largest legal admission record is under 3 KiB |
| `nestingDepth` | 1 | both records are one flat object |
| `offerRequestAggregateJsonNodes` | 7 | one object and six scalar members |
| `admissionAggregateJsonNodes` | 17 | one object and sixteen scalar members |
| `maximumSafeInteger` | 9007199254740991 | revision ceiling, shared with the assignment family |
| `uuidUTF8Bytes` | 36 | canonical UUID |
| `sha256Base64URLUTF8Bytes` | 43 | unpadded base64url SHA-256 |
| `formulaNameUTF8Bytes` | 229 | the reference identity maximum in `operation.v1` |
| `bottleTagUTF8Bytes` | 64 | the bottle tag maximum in `protocol-limits.v1.json` |
| `artefactSHA256HexUTF8Bytes` | 64 | hex SHA-256 |
| `mirrorURLUTF8Bytes` | 2048 | the Cut 1 URL maximum |

All three strict decoders enforce raw ingress bytes, nesting depth, aggregate JSON nodes, duplicate
member refusal, the exact member set, canonical unsigned integers and every member grammar above,
and all three read each bound from the generated constants of this file.

## 4. Operation failure reasons

`operation.v1` `operationFailureRequest`, `operationFailureReceipt` and `operationJournalRecord`
gain `mirror-admission-refused` and `mirror-admission-unavailable`. Both are legal only with stage
`prelaunch`: admission happens before the start request, so a launch never follows either.

- `mirror-admission-refused`: the control plane answered and refused (no current or selected
  assignment, no verified object, a mismatched tuple, a stale record, a lapsed lease), or the offer it
  returned did not match the endpoint's own operation, bottle tag, selected assignment or mirror base.
- `mirror-admission-unavailable`: no answer could be obtained (transport failure, a server error, an
  undecodable response, or the endpoint could not compute its bottle tag).

No existing record, digest or hash input changes. Existing failure records hash and decode exactly
as before.

## 5. Consumer contract (routes, for the two consumers)

These routes are not protocol bytes; they are recorded so both consumers build the same flow.

- `GET /agent/v1/homebrew-mirror-assignment/effective` returns 200 with the exact assignment bytes,
  or 204 when the endpoint has no current assignment (previously 401, which the endpoint could not
  tell apart from a lost session).
- `POST /agent/v1/homebrew-mirror-artefact-offers` takes an offer request and returns 200 with an
  admission record for the newest verified, unexpired materialisation of the operation's formula
  and the requested bottle tag under the endpoint's current selected assignment, or 409 when none
  is admissible. It persists nothing.
- `POST /agent/v1/homebrew-mirror-artefact-admissions` (existing) takes the admission record. 204
  admitted, 409 refused; the decision is recorded either way.

The endpoint, holding a selected assignment, runs offer then admission before it asks to start a
remote formula install or upgrade, and launches Homebrew only after a 204, with
`HOMEBREW_API_DOMAIN`, `HOMEBREW_ARTIFACT_DOMAIN` and `HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK=1` taken
from the assignment's Cut 1 configuration (batch 2026-08-17 section on environment mapping). It
checks the returned record against its own operation, target identity, bottle tag and selected
assignment identity, and that `mirrorUrl` starts with the configuration's `artifactBaseURL` followed
by `/`. Without a current assignment nothing changes.

## 6. Hash and revision consequences

The batch adds two schema identities at protocol version 1 and two enum values to `operation.v1`.
It adds no signed frame, signing purpose, policy `hashRevision` or digest input. `offerDigest` is the
existing operation offer digest, `assignmentDigest` the existing exact-body digest, and
`materialisationJobDigest` the control plane's authenticated opaque job identity, which consumers
compare and never recompute.

The new schemas and limits file change the binding-source fingerprint and generate Go, Swift and
TypeScript models and constants. Package exports, vectors and release archive membership change with
them; `just release-prepare` refreshes the archive and `release/v1.0.0/SHA256SUMS`. The cut is one
new commit SHA that the control plane and the macOS agent both pin.

## 7. Consumer dispositions

- **Go, control plane.** In scope: the offer route, the 204 assignment answer, the admission route
  decoding through `DecodeHomebrewMirrorArtefactAdmissionV1`, and a migration widening the
  `operation_failure_receipts` reason check for the two prelaunch reasons.
- **Swift, macOS agent.** In scope: assignment retention, receipt and selection, the offer and
  admission calls in the containment coordinator before start, the Homebrew environment mapping and
  the two failure reasons.
- **TypeScript.** Generated types, strict decoders and conformance only. No console surface.
- **agent-core and linux-agent.** Re-validated by compilation only; neither reads these records.

## 8. Deliberately out

- Dependency bottles. Admission covers the operation's own formula object. Dependencies fetched by the
  same Homebrew run come from `HOMEBREW_ARTIFACT_DOMAIN` with no fallback, so a missing one fails the
  run, but they are not admitted one by one.
- Scheduled reconciliation and local installs. They carry no operation tuple to admit, so an endpoint
  holding a selected assignment refuses them instead of fetching upstream.
- Casks. Cut 1 is formula-only; cask behaviour is unchanged.
- Any OS-level egress enforcement, mirror credential, endpoint byte verification beyond Homebrew's
  own bottle checksum, and any console surface.
