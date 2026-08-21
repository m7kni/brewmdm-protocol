# Protocol batch assessment — Linux device security and identity custody, 2026-08-21

## Status: frozen park; this document cuts nothing

This document is the frozen, document-first assessment for BMP-0010 and BMP-0012. The protocol cut
is **parked**. It changes no schema, limit, binding, generator, vector, decoder, consumer pin, package
manifest or wire representation. Preparing the release checksum after adding this document records
the documentation change only; it is not a protocol cut and does not satisfy either task's consumer
repin criteria.

The park is required because the completed BMA-0034 matrix proves a Swift/glibc build target and
artifact portability, but proves neither a Linux security-fact vocabulary nor a Linux
device-identity custody mechanism. The matrix consists of native x86_64 LXCs and native aarch64
Linux containers on OrbStack's aarch64 Linux VM on Apple Silicon. The arm64 rung is not bare metal.
Containers share or abstract the host kernel, boot chain, block devices, security policy and service
lifecycle that these contracts would claim to observe. Promoting their successful binary execution
to host-security or key-custody evidence would be a false pass.

The exact BMA-0034 compatibility evidence retained as an input is:

- x86_64: a Rocky Linux 10.0/glibc 2.39 build with the UBI9 Swift 6.1 toolchain produced candidate
  `4721e1c57f3d285aa880f18d9aa9bea33ad4bd26c0b7efb61400924df140228a`, requiring at most
  `GLIBC_2.38`, which executed byte-identically on Ubuntu 26.04, Debian 13, Rocky Linux 10.0 and
  Fedora 44 native x86_64 LXCs;
- arm64: a Rocky Linux 10.2/glibc 2.39 build with the UBI9 aarch64 Swift 6.1.2 toolchain produced
  AArch64 candidate `96bc0ba49846be1950a434ce1ebf0e147b3350e42982d73a5a0ac89bca93b885`, requiring at most
  `GLIBC_2.38` and no Swift shared library, which exited 0 with the exact hash on Ubuntu 26.04,
  Debian 13, Rocky Linux 10.2 and Fedora 44 containers on the OrbStack aarch64 Linux VM.

Those results close the toolchain/artifact compatibility premise only. They do not justify filling
the two deliberately blank Linux contracts below.

## 1. Frozen platform boundary and proposed record inventory

When evidence permits this batch to resume, all platform vocabularies use the closed wire enum
`macos | linux`. There is no default, alias, case folding or unknown-value fallback. Device facts
retain the human-readable operating-system names as the separate closed enum `macOS | Linux`, with
the exact pairs `macOS`/`macos` and `Linux`/`linux`; every schema branch and strict decoder must reject
a crossed pair.

Every record proposed to change in the eventual cut is named here. None changes in this
document-only slice.

| Record | Proposed change after the park is cleared |
|---|---|
| `device-facts:v1` | Widen `operatingSystem.name` to the closed `macOS | Linux` enum; replace `$defs.security` with a platform-discriminated union; require exact OS/security-platform pairing; advance `hashRevision` from `brewmdm.device-facts/v1` to `brewmdm.device-facts/v1.1`. |
| `device-enrollment-record:v1` | Reshape the closed record to require `platform` and `deviceIdentityCustody` and accept only an exact reviewed platform/custody pair. |
| `device-enrollment:v2` `$defs.interactiveClaimInitiation` | Add required `platform` and `deviceIdentityCustody`, so the preapproval body digest and device-key proof bind the claim's pair. `device-enrollment:v1` remains unchanged because the shipping flow is v2. |
| `device-enrollment-platform-prefix-proposal:v1` | Add required `deviceIdentityCustody`; require the proposal's platform/custody pair to be valid in `device-enrollment-record:v1`. |
| `device-enrollment-commitment:v1` `$defs.challenge` | Add required `deviceIdentityCustody` to the challenged, signed envelope. |
| `device-enrollment-commitment:v1` `$defs.submission` | Echo the exact required custody value from the challenge and signature. |
| Control-plane `EnrollmentReceiptV2` | Add required `platform`, `homebrewPrefix` and `deviceIdentityCustody`; issued and replayed responses return the stored immutable triple. This is a consumer HTTP record rather than a schema currently defined in this repository. |
| macOS-agent `BrewMDMEnrollmentBinding` | Persist the exact receipt platform, prefix and custody value under the existing device-key signature and reject a differing readback or later session. This is a consumer-local durable record. |
| Control-plane claim, challenge, authority-receipt and managed-endpoint persistence | Store the exact pair/triple at the relevant boundary and enforce equality before mutation; no historical row is assigned a manufactured value. These are consumer-local persistence records. |

`interactiveClaimCreated`, `claimConsumptionChallenge` in `device-enrollment:v2`,
`interactiveClaimStatus`, `ownerApprovalProjection`, and the preapproval `proof-submission` do not
gain duplicate custody fields. The initial claim body's existing `bodyDigest` binds the proposed
platform/custody pair through preapproval; the later proposal and commitment carry the pair
explicitly. Device-authentication session and key-rotation records are also unchanged: they derive
authority from the immutable managed endpoint and device key after completion and cannot revise the
enrolment pair.

## 2. Device-facts security union

### 2.1 Exact macOS variant

The macOS variant is fully known and preserves the current field names, types and null semantics. It
adds only the required discriminator:

```json
{
  "platform": "macos",
  "systemIntegrityProtectionEnabled": null,
  "fileVaultEnabled": null,
  "gatekeeperEnabled": null,
  "firewallEnabled": null,
  "secureBoot": null,
  "xprotectVersion": null
}
```

The four Boolean members remain `boolean | null`; `secureBoot` remains
`full | medium | none | null`; `xprotectVersion` remains non-empty bounded UTF-8 or `null`. Within
this macOS-only branch, `null` continues to mean the applicable fact could not be collected. A
macOS member is structurally impossible in the Linux branch, so it can never mean
not-applicable there.

### 2.2 Linux variant is deliberately not invented

Only the discriminator `platform: linux` is frozen. **The Linux security members and their closed
vocabularies are not frozen, so there is no valid Linux security variant to cut yet.** Shipping an
empty Linux branch would evade the task while claiming a security union; copying the macOS members,
or naming apparent analogues for disk encryption, host firewall, mandatory access control or secure
boot, would claim collectability the evidence did not test.

The concrete resume boundary is a collector assessment on supported endpoint hosts or full VMs that
own their kernel, boot chain and root filesystem. Containers from the BMA-0034 compatibility matrix
do not satisfy it. For every proposed Linux member, on Ubuntu 26.04, Debian 13, Rocky Linux 10 and
Fedora 44 on both x86_64 and arm64, the assessment must record:

1. the exact kernel API, file or fixed command read, including the bytes and closed values it can
   return;
2. the principal and privilege needed by the shipping agent service;
3. separate meanings for enabled/disabled, unavailable-to-this-principal, unsupported and
   not-collected, without turning any of them into a compliance pass;
4. behavior when the relevant subsystem, package, mount, firmware interface or command is absent;
5. evidence that a container or hypervisor projection is not being reported as the endpoint host's
   state; and
6. the same decoder-facing vocabulary across all eight D4 cells, or an explicit decision to omit a
   fact that is not uniformly truthful.

After that evidence exists, the batch document must be superseded by a new immutable document that
lists every Linux member, exact type, null semantics and source before any schema edit. Until then,
BMP-0010 acceptance criteria for an exact Linux variant, a decoder refusal and consumer reads remain
open.

## 3. Platform-discriminated device-identity custody

### 3.1 Exact macOS vocabulary

The macOS pair remains exactly:

```text
platform = macos
deviceIdentityCustody = system-keychain-root-helper/v1
```

`system-keychain-root-helper/v1` keeps its current meaning: the signing-only root helper owns the
System Keychain P-256 identity and signs only the closed purposes. This batch does not widen that
helper, add command execution, add Homebrew mutation, add a mach service or attempt Secure Enclave.

### 3.2 Linux custody is deliberately not named

There is no truthful Linux custody identifier in the current sources. The macOS agent's production
identity path is fixed to `system-keychain-root-helper/v1`; its Linux-neutral target boundary
explicitly excludes the root-helper and Keychain modules. The reserved Linux-agent repository has no
implementation to inspect. BMA-0034 built and ran a probe; it did not create, persist, reload or use a
device identity key under a Linux service principal. Therefore this document does not manufacture a
file-, TPM-, keyring- or daemon-named custody value.

The concrete resume boundary is a separately reviewed Linux identity implementation that proves, on
supported endpoint hosts or full VMs for all eight D4 cells:

1. one named service principal creates or imports a P-256 key, returns the public X9.63 point and
   produces P1363 signatures for the existing closed purposes;
2. the private key survives service restart and host reboot without an interactive login, while key
   bytes never enter source, argv, logs, URLs, evidence or the control plane;
3. exact storage ownership, mode, parent-directory ownership, no-follow behavior, atomic creation,
   crash recovery and replacement refusal are proven against symlink, hard-link, rename and
   partial-write cases;
4. the signing boundary grants no command execution or package-mutation authority and has a closed
   request/peer-authentication contract;
5. failure, unavailable and corruption states fail closed without generating a replacement identity
   behind an enrolled device's back; and
6. a fresh SECURITY review passes the implementation and the identifier's semantics.

Only then may a new document freeze the Linux identifier and close the two-value custody vocabulary.
Until then a claim with `platform: linux` is refused before challenge allocation and before any
managed-endpoint mutation. The macOS custody value must never be defaulted or copied onto a Linux
claim.

## 4. Equality, commitment, receipt and replay obligations

Once the Linux custody value exists, the eventual cut is atomic across these obligations:

1. **Claim:** `interactiveClaimInitiation` carries the endpoint's compiled `platform` and actual
   signing key's `deviceIdentityCustody`; the control plane strictly decodes and persists both exact
   bytes with the pending claim. The server does not select custody for the endpoint.
2. **Proposal:** the later proposal repeats the exact claim pair beside `homebrewPrefix`. The control
   plane rejects any claim/proposal inequality before allocating the commitment challenge and binds
   the exact proposal bytes with `bodyDigest`.
3. **Commitment:** challenge and submission repeat the same pair. `deviceIdentityCustody` becomes one
   new length-prefixed signed frame immediately after `platform` and before `homebrewPrefix`, raising
   `device-enrollment-commitment-limits.v1.json` `signedFrames` from 17 to 18. Both peers compare the
   challenged pair and proposal digest with their retained values before signing or verification.
4. **Receipt:** successful completion returns the exact platform/prefix/custody triple. The endpoint
   compares it with the claim, proposal and signed commitment before persisting a binding.
5. **Replay:** idempotent completion may return only the originally stored receipt when request
   fingerprint, claim, device, key, platform, prefix and custody all equal. A new correctly signed
   request with any unequal member conflicts before mutation and does not receive the old receipt.
6. **Managed endpoint:** the completion transaction writes the exact triple to the immutable endpoint
   row and the authority receipt. Later facts, sessions, environment variables, command arguments or
   server defaults cannot amend it. Any authority path needing the platform or custody reads this
   enrolled value, not an observational device-facts report.

No migration or default assigns `macos`, `/opt/homebrew` or
`system-keychain-root-helper/v1` to a historical or null row. Existing evidence-bearing rows remain
unclassified and platform-dependent authority fails closed until destructive unenrolment and fresh
enrolment produce the reviewed pair. There is no in-place custody transition in this batch.

## 5. Hash, revision and vector consequences of the eventual cut

The device-facts shape change advances its `hashRevision` to
`brewmdm.device-facts/v1.1`; the `urn:brewmdm:protocol:device-facts:v1` schema ID and generated type
name remain. Old and new required-member shapes must never claim the same hash revision.

The enrollment schema IDs and protocol-version values remain v1/v2 as named above, consistent with
the pre-v1 immutable-commit model. Adding custody changes proposal bytes, the proposal body digest,
the commitment's signed-frame count, all signed bytes and all commitment signatures. Valid vectors
must be regenerated from retained fixture-only test keys; mutation vectors must prove platform,
prefix and custody independently affect the digest/signature and that cross-platform pairs fail in
Go, Swift and TypeScript strict decoders. No compatibility decoder accepts the old required-member
shape under the new repository revision.

The eventual protocol cut is one commit and one consumer repin per repository after schemas, limits,
generated bindings, strict decoders and vectors move together. A repin proves compilation only.
Consumer tests named below must prove each changed contract is actually read.

## 6. Complete consumer dispositions

### Protocol repository

| Consumer surface | Disposition after the park clears |
|---|---|
| Device-facts schema, limits, generator, Go/Swift/TypeScript bindings and strict decoders | In scope together. Enforce the exact OS/platform pairing, branch-specific exact keys, `v1.1` hash and an out-of-vocabulary refusal. A decoder test must prove a macOS-only member cannot be expressed in a Linux record. |
| Device-facts valid/invalid vectors and conformance suites | In scope. Carry one valid record per platform and mutations for crossed discriminators, wrong branch members, unknown platform and every Linux closed value. |
| Enrollment record, proposal and commitment schemas; commitment limits | In scope together only after Linux custody is named. Freeze the two exact platform/custody pairs and 18 signed frames. |
| Enrollment generated bindings, hand-written decoders, signed-byte builders and vectors in all three languages | In scope. Each language must read/refuse custody rather than compile a generated member only; signed bytes and genuine fixture signatures must agree byte-for-byte. |
| Package archive and `release/v1.0.0/SHA256SUMS` | Integration output, regenerated once after all source contracts. In this parked slice the checksum changes only because this document is a release input. |

### macOS agent and future Linux producer

| Consumer surface | Disposition after the park clears |
|---|---|
| `MacOSDeviceFactsCollector` | In scope: emits the exact `macOS`/`macos` branch and preserves all six existing fact sources and null meanings. |
| `DeviceFactsReportClient` and agent HTTP transport | Revalidated as framing-only after the new strict decoder accepts the selected branch; its read proof is decode-before-send, not compilation. |
| Future Linux device-facts collector | Blocked: it does not exist, and its per-field eight-cell host evidence is the BMP-0010 resume boundary. No protocol cut precedes it. |
| `DeviceIdentityKeyBacking`, production key provider, root-helper/XPC contract | In scope for macOS read proof: the claim value is obtained from the actual signing key backing and remains `system-keychain-root-helper/v1`, not duplicated as an unrelated literal. |
| `InteractiveDeviceEnrollmentClient` and enrollment application models | In scope: carry claim/proposal/commitment/receipt custody, compare exact equality at every transition and preserve byte-identical replay. |
| `BrewMDMEnrollmentCustodian` and `BrewMDMEnrollmentBindingStore` | In scope: persist the exact triple under the device-key signature, refuse readback or session inequality and define no migration/default for legacy bindings. |
| Future Linux identity provider and durable binding store | Blocked on the separately reviewed Linux custody implementation and identifier described above. |

### Control plane and console

| Consumer surface | Disposition after the park clears |
|---|---|
| `internal/devicefacts/service.go` and device-facts HTTP routes | In scope: strict-decode the union, require the report platform to equal the immutable managed-endpoint platform before insert/replay, and return the exact branch. JSONB needs no per-security-field migration. |
| Device-facts OpenAPI generation in `internal/httpapi/router.go` | In scope: publish the exact union and discriminator relationship rather than the current macOS-only object. |
| `internal/groups/dynamic.go` | Revalidated and mixed-fleet tested. Its current device-facts predicates use OS version, hardware model and architecture rather than security members; unknown stays non-matching. Any later security predicate must be platform-qualified and must not turn not-applicable or not-collected into a match. |
| `internal/ownerread/service.go` fleet summary | Revalidated as security-unaware; add/retain platform context and reject a stored facts platform that differs from the endpoint platform. It must not infer posture from absent branch fields. |
| `internal/export/export.go` | In scope: export the exact branch. Branch absence means not-applicable; a present branch member with `null` means not-collected. CSV projection must carry an explicit platform/status representation rather than flattening a missing macOS member to false. |
| `internal/store/externaldevicemetadatadb/queries.go` | Revalidated and tested: it decodes facts and reads serial, model, OS name and version, not security. It accepts both exact branches and never treats the observational OS name as enrolment authority. |
| `web/src/admin-api.ts` | In scope: strict-decode both branch shapes and reject crossed/unknown discriminators. |
| `web/src/features/fleet/device-detail-facts-panels.tsx` | In scope: switch on the security discriminator before rendering. Linux never renders SIP, FileVault, Gatekeeper or XProtect; `null` is shown as not reported, never healthy. |
| Fleet-list facts summaries and their tests | Revalidated as security-unaware, with both managed-endpoint platforms present. |
| Claim initiation/challenge/completion services, agent routes and enrollment OpenAPI | In scope only after custody is named: enforce the equality chain and expose the exact receipt triple. |
| Claim, challenge, authority-receipt and managed-endpoint database constraints | In scope only after custody is named: preserve exact values and reject invalid pairs/triples before mutation; no default or backfill. |

The reserved Linux-agent repository is not a proven consumer: it is effectively empty and has no pin,
collector, identity provider, durable store or decoder call to validate. It must not be listed as
green by analogy to the macOS agent.

## 7. Deliberately excluded

- Any schema, limit, binding, generator, vector, decoder, package export, consumer pin or consumer
  implementation change in this document-only slice.
- Any assertion that the BMA-0034 container matrix proves host boot, firmware, block-device,
  security-policy, service-restart or key-persistence behavior.
- A nullable cross-platform security superset, an empty Linux security branch, or reuse of macOS
  field names for approximate Linux concepts.
- A guessed Linux custody identifier or reuse of `system-keychain-root-helper/v1` on Linux.
- Secure Enclave, TPM, remote KMS, recovery/escrow, key rotation, in-place custody transition,
  command execution, package mutation, a new macOS privilege service or a broadened root helper.
- Backfilling platform or custody for historical claims, receipts, endpoints or binding files.
- Repinning either consumer, cutting a release, publishing a package, deploying or exercising live
  enrollment.

## 8. Resume decision

This assessment is complete as a frozen park, not as the batch BMP-0010 and BMP-0012 ultimately
require. Resume only when both independent inputs exist:

1. an eight-cell host/VM Linux security collector assessment that can freeze the exact Linux branch;
   and
2. an implemented, reboot-persistent, eight-cell Linux device-identity custody path with a fresh
   SECURITY PASS and a reviewed identifier.

If only one arrives, update neither protocol contract: the tasks were paired so both consumers repin
one immutable revision once. The successor document must cite the evidence, replace both deliberately
blank vocabularies, and be frozen before the first schema edit.
