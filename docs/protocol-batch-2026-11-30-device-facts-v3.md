# Protocol batch: platform-keyed device facts v3

This batch cuts the facts half of the
[2026-11-26 design](protocol-batch-2026-11-26-linux-custody-and-security-facts.md) for
[protocol #60 (platform-keyed security facts, BMP-0010)](https://github.com/m7kni/brewmdm-protocol/issues/60).
Section 5 of that design defines every member, its meaning and its positive rule. This document
freezes what is cut, and records where the cut differs from that design's plan.

## Decisions

| Decision | Reason |
| --- | --- |
| Facts are cut without the custody records of #61 (platform-discriminated custody). | No facts member depends on a custody record. The 2026-11-26 sequence put both in one pull request to repin consumers once. The issue's criteria were rewritten on 2026-11-28 and no longer tie them. |
| The cut does not wait for the Linux agent's collector. | The rewritten criteria ask for strict decoders, explicit `unknown` values and a collectability check on four images. They replaced the host matrix. The check below is that gate, and it must be green before this lands. |
| `hardware.marketingName` and `hardware.serialNumber` must be `null` on Linux. | Section 5 gives both the value `null` and puts the hardware serial out of the batch. Refusing any other value keeps a later privileged read from arriving without a revision. |
| The union is three types: one closed type for each branch, and one that holds exactly one branch. | A macOS-only member then has no place on a Linux record in Go, Swift or TypeScript, and the decoder refuses it on the wire. |
| `unknown` is the only value for a Linux security source that could not be read. | `null`, a missing member and an empty string are refused, so no value can mean both "not collected" and "off". |

## Records

`schema/device-facts.v3.schema.json`, `urn:brewmdm:protocol:device-facts:v3`, hash revision
`brewmdm.device-facts/v3`. The root is a `oneOf` of two closed objects, keyed by the required
`platform`: `macos` or `linux`. Any other platform is refused and there is no default branch.

- **macOS** has the v2 members, types and null meanings, plus `platform`. `operatingSystem.name` is
  `macOS`. `daemonPrivacyGrants`, `configurationProfiles` and `homebrewPrefixObservations` stay
  optional, and exist only here.
- **Linux** has `operatingSystem` `{name: "Linux", distributionId, version, kernelRelease}`, the v2
  `hardware` and `runtime` keys, and the required `security` members below. It has no optional
  member and no `build`.

| Linux security member | Values |
| --- | --- |
| `uefiSecureBoot` | `enabled`, `disabled`, `not-uefi`, `unknown` |
| `kernelLockdown` | `none`, `integrity`, `confidentiality`, `unknown` |
| `selinux` | `enforcing`, `permissive`, `not-active`, `unknown` |
| `appArmor` | `enabled`, `not-active`, `unknown` |
| `rootVolumeEncryption` | `dm-crypt`, `none`, `unknown` |

Facts v1 and v2 keep their schemas, decoders, vectors and digests. No decoder reads another revision.

## Bounds

`schema/device-facts-v3-limits.v1.json` holds `distributionIdUtf8Bytes` and
`kernelReleaseUtf8Bytes`. Linux `version` uses the existing `osVersionUtf8Bytes`. Every other bound,
ingress, depth and node count included, comes from the unchanged `schema/device-facts-limits.v1.json`.
A test in each language reads the new file and applies each value at the maximum and one past it.

## Interfaces

| Language | Decoder | Types |
| --- | --- | --- |
| Go | `DecodeDeviceFactsV3([]byte) (DeviceFactsV3, error)` | `DeviceFactsV3` holds `MacOS` or `Linux`. Its JSON encoder refuses no branch, both branches and any record the decoder refuses. |
| Swift | `DeviceFactsProtocolV3.decode(_:)` | `DeviceFactsV3` is an enum with a `macos` and a `linux` case. |
| TypeScript | `decodeDeviceFactsV3(raw)` | `DeviceFactsV3` is a union discriminated by `platform`. |

The state types of the Linux vocabularies are generated from the schema.

## Hashes and vectors

Canonical bytes include `platform`, so a v3 digest never equals a v2 digest for the same Mac.
`vectors/valid/device-facts-cases-v3.json` holds the canonical bytes and digest of one full record
for each platform, and the accepted cases. `vectors/invalid/device-facts-v3.json` holds the refused
cases. All three languages and the schema run both files. A schema test fails if a Linux state has no
accepted case, or a security member has no case that refuses it on the other platform.

## Collectability check

`just linux-facts` builds `go/internal/linuxfactscheck` and runs it as a non-root user, without a
network, on one Debian-family and one RHEL-family image of the Docker daemon's own architecture. CI
runs it on an x86_64 and an arm64 runner, which gives the four images. It never uses emulation.

On each image it builds a record from that image's sources, decodes it strictly, and checks the
distribution and architecture. It also reports whether it could open each security source.

**What it does not prove.** The images are containers, where the sources describe the host, so every
security member is `unknown`. The check proves decoding, the common members and the unknown path.
The positive rules in section 5 stay unproven until the Linux agent's collector runs on a host. If a
host shows that a member cannot be read as section 5 says, a new facts revision replaces this one.

## Consumers

Nothing is repinned here.

| Consumer | Disposition |
| --- | --- |
| Control plane | Reads facts v1 and v2 and is unaffected until it dispatches on v3. It then refuses a report whose `platform` differs from the endpoint's platform of record, and switches detail panels, exports, groups, summaries and compliance rules on `platform`. `unknown` never meets a requirement and never exports as `false`. |
| macOS agent | Keeps sending v2. Adopting v3 adds only `platform`. |
| Linux agent | Sends only v3. Its collector and the section 8 collector fixtures belong to that repository. |
| Agent core | Holds no facts code. Repin and read back the compiled protocol revision. |

A repin proves that a consumer compiles. It does not prove that the consumer reads v3.

## Out of this batch

Custody, enrolment and their version 2 and 3 records, any Linux enrolment admission, a firewall fact,
AppArmor profile enforcement, TPM facts, the Linux hardware serial and Linux prefix observations.
