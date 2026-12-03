# Protocol batch: platform-keyed device facts v3

A Linux device must not appear compliant because a macOS field was absent or false. Facts v3
makes the whole report a closed union, rather than adding nullable Linux fields to a macOS record.
This batch cuts only the facts part of section 5 of the
[Linux facts design](protocol-batch-2026-11-26-linux-custody-and-security-facts.md).

## The record

`schema/device-facts.v3.schema.json` has ID `urn:brewmdm:protocol:device-facts:v3` and hash revision
`brewmdm.device-facts/v3`. It requires exactly one branch selected by `platform`:

- `macos` requires `operatingSystem.name: "macOS"`. It keeps the v2 members and null meanings.
  Optional `security.daemonPrivacyGrants`, `configurationProfiles` and `homebrewPrefixObservations`
  belong only to this branch. A macOS null still means applicable but uncollected.
- `linux` requires `operatingSystem.name: "Linux"`. The operating system members are `name`,
  nullable `distributionId` (the os-release ID, with lowercase ASCII letters, digits, dots,
  underscores or hyphens), nullable `version` (os-release VERSION_ID) and required non-null
  `kernelRelease` (the kernel release). There is no `build`. `hardware` and `runtime` keep the
  existing keys. Linux requires `hardware.marketingName` and `hardware.serialNumber` to be null.
  For the other nullable Linux common fields, missing, unreadable, malformed or over-bound source
  data is not a fact. An unusable kernel release or unsupported architecture means no report.

An absent, unknown or crossed discriminator is refused. Neither branch accepts undeclared fields.
The Linux security object requires every member below. These are observations, not attestations.

| Member | Closed states |
| --- | --- |
| `uefiSecureBoot` | `enabled`, `disabled`, `not-uefi`, `unknown` |
| `kernelLockdown` | `none`, `integrity`, `confidentiality`, `unknown` |
| `selinux` | `enforcing`, `permissive`, `not-active`, `unknown` |
| `appArmor` | `enabled`, `not-active`, `unknown` |
| `rootVolumeEncryption` | `dm-crypt`, `none`, `unknown` |

Read the positive rules in the linked design. For a missing, denied, unrecognised or out-of-scope
source, send `unknown`, not null, an omitted member or a negative state. `appArmor: enabled` does
not certify profile enforcement. `rootVolumeEncryption` is about the root filesystem, not the
volume holding a local key or the strength of its unlock method.

## Bounds and bytes

`schema/device-facts-v3-limits.v1.json` owns the byte bounds for `distributionId` and
`kernelRelease`. `schema/device-facts-limits.v1.json` still owns every existing bound, including
Linux `version` and the ingress byte, depth and aggregate node budgets. Conformance exercises the
new bounds at the limit and one past it, including multibyte text where allowed.

The strict entry points are Go `DecodeDeviceFactsV3`, Swift `DeviceFactsProtocolV3.decode` and
TypeScript `decodeDeviceFactsV3`. They validate the original JSON bytes before interpreting the
branch. Do not decode and re-encode the input before dispatching: duplicate members and malformed
byte sequences cannot be recovered from a parsed object. The revision-specific readers never fall
back to another revision. v1 and v2 keep their wire shapes, readers, canonical bytes and digests.

Canonical v3 bytes include the new revision and platform; they do not reuse the v2 digest of the
same macOS observation. The committed v3 vectors pin canonical bytes and SHA-256 for both branches,
and exercise negative cases on the actual strict decoders. The control plane's observation identity
remains the SHA-256 of the exact original HTTP body, not the canonical digest or a digest of JSONB.

## Hosted image checks

CI runs a non-root, offline smoke check on a Debian-family and a RHEL-family image on each of the
native x86_64 and arm64 Docker daemons. It checks actual common sources, decodes the produced
record and reports availability of security sources without recording their values. All security
members must be `unknown` in a container: the sources do not describe a managed host. This checks
container collectability and the unknown path, not positive security states on a host. Positive
collector tests belong to the Linux agent.

## Consumer dispositions

| Consumer | Adoption and evidence outside this cut |
| --- | --- |
| Control plane | Keep v1/v2 ingress and reads. When adopting v3, select its decoder using the exact revision and original bytes. Match its platform to the endpoint's platform of record before replay or insert. Refuse unclassified endpoints rather than inferring from OS name; use only an approved legacy Mac classification. Exercise an authenticated mixed-fleet fixture through owner/API detail, console, exports, dynamic groups, fleet summaries and compliance. Branch on the platform: macOS-only fields are not applicable on Linux, `unknown` never satisfies a posture requirement, groups match `unknown` only by explicit rule, and exports keep `unknown` literally. A new full head does not inherit old values. Revalidate generic metadata and time-zone reads and keep ADE/DDM correlation macOS-only. |
| macOS agent | Repin with its selected agent-core tag and exercise the existing collector and upload path, which emits v1. The control plane must continue to accept both v1 and v2 during updates. Future macOS v3 adoption adds the discriminator; this cut does not change the producer. |
| Linux agent | Repin with its selected agent-core tag. Keep the older offline `brewmdm observe` inventory v1 output; it is not a device facts producer. Adopt only the Linux v3 branch when the authenticated reporting service is ready, with positive host-collector fixtures and an actual upload and readback. |
| Agent core | No facts producer or consumer. Repin, read back the compiled protocol revision and revalidate existing inventory behaviour. |

No consumers are repinned here. Compilation after a repin is not evidence that a consumer reads
v3. Each adopting consumer needs a behaviour check against its exact pin.

## Outside this cut

Linux identity custody, enrolment and admission are separate. Facts grant no authority. This batch
adds no privileged reads, hardware serial on Linux, Linux prefix observation, firewall fact,
AppArmor profile enforcement or TPM fact. It does not change claims, sessions or older agents.
