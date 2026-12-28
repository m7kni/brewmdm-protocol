# Protocol batch: authorised Ubuntu 24.04 security updates, 2026-12-28

Linux device facts v5 carries a read-only security update assessment. Executing an operator-reviewed
subset of those Ubuntu 24.04 (`noble-security`) upgrades needs a separate, server-signed work
contract that a dedicated root package-manager job verifies itself, plus unsigned host status and
execution result records. Existing device facts, policy bundles and signing helper purposes cannot
carry it because the root updater must verify a closed package plan independently of the
unprivileged daemon and with four-byte framing for plans larger than 64 KiB.

## Contract

| Record | Schema | Signed |
| --- | --- | --- |
| Signed update request | [`ubuntu-security-update-request.v1.schema.json`](../schema/ubuntu-security-update-request.v1.schema.json) | Yes, by the policy signing key |
| Host status and assessment | [`ubuntu-security-update-status.v1.schema.json`](../schema/ubuntu-security-update-status.v1.schema.json) | No |
| Execution result | [`ubuntu-security-update-result.v1.schema.json`](../schema/ubuntu-security-update-result.v1.schema.json) | No |

[`ubuntu-security-update-limits.v1.json`](../schema/ubuntu-security-update-limits.v1.json) is the
sole source of every numeric bound across Go, Swift and TypeScript. The schemas describe wire
structure. Strict decoders also refuse duplicate, escaped or unknown member names, non-canonical
integers, unpaired surrogates, invalid UTF-8, explicit null values on optional members and a
leading byte order mark.

## Signature and refusal order

The outer envelope (`UbuntuSecurityUpdateEnvelopeV1`) carries `schemaVersion` (`1`), `payload`
(unpadded base64url of the signed UTF-8 JSON payload bytes) and `signature` (unpadded base64url of
a 64-byte low-S ECDSA P-256 signature).

The signed preimage frames two fields in order, each prefixed by its four-byte big-endian byte
length:

1. the domain string `brewmdm-ubuntu-security-update-v1`;
2. the exact decoded `payload` bytes.

The domain is distinct from `brewmdm-script-work-v1` and all effective-policy v2 domains. Every
reader verifies the low-S ECDSA P-256 signature over the framed raw bytes before parsing `payload`
as JSON.

Authentication evaluates in order:

1. envelope structure, byte limits and base64url grammar (`malformed`);
2. low-S ECDSA P-256 signature over framed raw bytes (`signature-invalid`);
3. strict payload decode and bounds (`malformed`);
4. server binding: `instanceId` and `signingKeyEpoch` (`wrong-server`);
5. host binding: `deviceId` and `deviceKeySha256` (`wrong-host`);
6. clock skew: `issuedAt <= now + futureSkewMilliseconds` (`issued-in-future`);
7. expiry: `now < expiresAt` (`expired`).

Accepted authentication returns the decoded payload and `requestDigest`, the 43-character unpadded
base64url SHA-256 of the exact decoded payload bytes. Replay protection, host switch state, stop
file precedence, OS release checks and local APT state checks remain owned by the root job using
the closed `refusalReason` vocabulary.

## Record rules

- **Signed payload (`UbuntuSecurityUpdatePayloadV1`):** Closed constants lock `distribution` to
  `"ubuntu"`, `release` to `"24.04"`, `suite` to `"noble-security"` and `origin` to `"Ubuntu"`.
  `expiresAt` is strictly greater than `issuedAt` and within `maximumRequestLifetimeMilliseconds`.
  `packages` holds between one and `maximumPackagesPerPlan` entries, strictly sorted by
  `(name, architecture)` with no duplicates, each naming exact `installed` and `candidate` Debian
  versions (which must differ), archive `component`, lowercase hex `sha256` and `selection`
  (`requested` or `linked`).
- **Host status (`UbuntuSecurityUpdateStatusV1`):** Carries `runnerVersion`, `switchState`,
  `trustState`, required nullable `rebootRequired`, optional `lastRefusal`, and a discriminated
  `assessment` (`stale`, `unavailable`, or `complete`). `keyEpoch` and `keyFingerprint` are present
  if and only if `trustState` is `ready`. A `complete` assessment requires `observationId`,
  `observedAt`, `indexDate`, `indexExpiresAt` (UTC RFC 3339 whole seconds with
  `indexDate <= observedAt < indexExpiresAt`) and unique `(name, architecture)` candidates.
  `requiredUpgrades` is strictly sorted by `(name, architecture)`, excludes self, references only
  `eligible` candidates present in `updates`, and is empty unless `planStatus` is `ready`.
  `blockReason` is permitted only when `planStatus` is not `ready`.
- **Execution result (`UbuntuSecurityUpdateResultV1`):** Unsigned evidence matched by the server to
  its persisted signed request via `runId`, `instanceId`, `deviceId`, `deviceKeySha256` and
  `requestDigest`. `refusalReason` is required if and only if `outcome` is `refused` or
  `unavailable`. `startedAt` is present if and only if APT commit started (`succeeded`, `failed` or
  `outcome-unknown`), with `startedAt <= finishedAt`. `dpkgExitCode` (0 to `dpkgExitCode` in the
  limits file) is permitted only when APT commit started. `rebootRequiredBefore`,
  `rebootRequiredAfter`, `observedBefore` and `observedAfter` are required nullable members.
  `packages` lists one to `maximumPackagesPerPlan` entries in strictly sorted plan order, and
  `resultBytes` (1 MiB) budgets worst-case `maximumPackagesPerPlan` results carrying max-length
  versions across all four version fields per package.

## Vectors

[`ubuntu-security-update-v1.json`](../vectors/ubuntu-security-update-v1.json) holds valid records
for every state and outcome, boundary mutations at each limit and one past it, unsorted and
duplicate package cases, raw malformed inputs, sized padding checks, and signed envelopes proving
signature-before-parse, low-S enforcement, domain separation from `brewmdm-script-work-v1` and
every authentication refusal. Test signing keys were generated solely for the vector file and
discarded.

## Consumer disposition

- **Control plane (`brewmdm-control-plane`):** In scope. Repin, ingest host status and results,
  compute reviewed dependency closures, recheck requester authority and sign update payloads.
- **Agent core (`brewmdm-agent-core`):** In scope. Repin and implement the platform-neutral HTTP
  client for status, work and result endpoints.
- **Linux agent (`brewmdm-linux-agent`):** In scope. Repin; unprivileged collector and daemon relay
  status, work and results, while the separate root updater service verifies envelopes and writes
  results with the Swift codecs.
- **macOS agent (`brewmdm-macos-agent`):** Unaffected (compile-only repin). No existing schema,
  enum, field or limit changes.

## Deliberately out of scope

- `schema/linux-signer-purpose.v1.schema.json` and `brewmdm-signer.service` are unchanged.
- `schema/device-facts.v5.schema.json` and all existing records and limits are unchanged.
- Arbitrary shell commands, scripts, APT sources, mirrors and APT flags are excluded from the wire
  contract.
- Reboot commands, rollback directives and automatic retry of `outcome-unknown` runs are excluded.
