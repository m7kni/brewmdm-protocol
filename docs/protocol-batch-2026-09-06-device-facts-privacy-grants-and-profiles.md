# Protocol batch: daemon privacy grants and installed configuration profiles, 2026-09-06

## Status and revision boundary

This document freezes the batch before any schema or binding change. It extends
`urn:brewmdm:protocol:device-facts:v1` with two optional members so an endpoint can report
the TCC grant state of its own signed daemon and the configuration profiles installed on the
Mac. The hash revision stays `brewmdm.device-facts/v1`: every document valid before this batch
stays valid, its canonical bytes and digest do not change, and the two members are absent from
every such document. This is a minor release under `docs/compatibility.md`.

The two consumers that were waiting on this cut are the macOS agent's BMA-0062 AC3 (the
permission state collected as a device fact) and the control plane's BMC-0131 AC3 (the
per-device installed-profile view showing each entry's source). Neither is implemented by this
batch. The batch is the wire contract, the bounds and the strict decoders in all three languages.

## Records

### `security.daemonPrivacyGrants`, optional

An object with exactly two required members, `fullDiskAccess` and `appManagement`. Each is one
of the closed strings `granted`, `denied` or `undetermined`. The member reports the grant state
of the signed daemon identity that produced the facts, not of the CLI, the companion app or any
user. `undetermined` means the daemon ran its probe and could not decide; absence means the
producing agent does not probe at all. The two are deliberately distinct so the console can tell
an old agent from a failed probe.

The probes themselves are agent work and are not specified here beyond one rule: a probe must
not mutate the system. Reading a protected path decides Full Disk Access; App Management is
decided without writing into any application bundle. An agent that cannot decide App Management
without a write reports `undetermined`.

### `configurationProfiles`, optional

An array of objects, each with exactly six required members:

| Member | Type | Bound |
| --- | --- | --- |
| `identifier` | non-empty string | `profileIdentifierUtf8Bytes` |
| `uuid` | non-empty string | `profileUuidUtf8Bytes` |
| `displayName` | string or null | `profileDisplayNameUtf8Bytes` |
| `organization` | string or null | `profileOrganizationUtf8Bytes` |
| `installedAt` | RFC 3339 date-time or null | must not be after `collectedAt` |
| `scope` | `device` or `user` | closed |

`uuid` is the profile's PayloadUUID as installed. It is a bounded string rather than a UUID
pattern because third-party profiles do not always carry RFC 4122 values, and refusing them would
hide exactly the entries an operator most wants to see. The pair `(scope, uuid)` is unique within
one document; a duplicate refuses the whole record. An empty array means the agent enumerated
profiles and found none. Absence means the agent does not enumerate profiles.

The array carries no source attribution. Which entries BrewMDM itself delivered is a control-plane
judgement made by matching `identifier` and `uuid` against its own enrolment profile and its raw
profile deliveries; everything else is shown as installed by something other than BrewMDM. Putting
a source claim on the wire would let an endpoint assert provenance the server cannot check.

## Bounds

All numeric bounds live in `schema/device-facts-limits.v1.json` and nowhere else. This batch adds
`maximumConfigurationProfiles` (128), `profileIdentifierUtf8Bytes` (256), `profileUuidUtf8Bytes`
(64), `profileDisplayNameUtf8Bytes` (256) and `profileOrganizationUtf8Bytes` (256), and widens the
ingress envelope so a full profile list fits: `outerIngressBytes` 16384 to 65536 and
`aggregateJsonNodes` 128 to 1024. `nestingDepth` stays 4, which the new object and array both
respect. Widening an ingress bound accepts more, never less, so it is compatible.

## Strictness

The three strict decoders keep their exact-key discipline. Each top-level and nested object is
still checked as an exact key set; the two new members are the first optional keys the device-facts
decoders have carried, so each decoder gains an exact-with-optional check that admits a key set
equal to the required set plus any subset of the optional set. An explicit `null` for either
optional member is refused: absence is the only encoding of "not collected". Unknown members,
duplicate keys, over-bound strings, empty strings where a value is required, unknown grant states,
unknown scopes, duplicate `(scope, uuid)` pairs, and an `installedAt` after `collectedAt` are all
refused.

## Consumer dispositions

- Go, control-plane: `DecodeDeviceFactsV1` accepts both shapes. `DeviceFactsV1` gains
  `Security.DaemonPrivacyGrants *DaemonPrivacyGrantsV1` and
  `ConfigurationProfiles *[]ConfigurationProfileV1`, both nil when absent and both encoded by
  omission when nil so a round trip preserves the absent state. The existing `devicefacts`
  service stores facts as jsonb and is re-validated by the repin; projecting the new members into
  the device view and attributing profile sources is BMC-0131 and BMA-0062 work.
- Swift, macOS agent: `DeviceFactsV1` gains the same two optionals. The collector at this revision
  emits neither member until BMA-0062 lands the probes and the profile enumeration; encoding a nil
  optional omits it, so the agent's wire output is byte-identical to today's until then.
- Swift, agent core: the core carries no device-facts producer or consumer. It is repinned before
  either product so its embedded protocol revision equals the products' direct pin.
- TypeScript: the generated interface and strict decoder carry the same contract for tooling and
  conformance. The console does not infer either member from anything else.
- Linux agent: reserved only. The `operatingSystem.name` constant stays `macOS` and nothing here
  changes that.

## Vectors and tests

`vectors/valid/device-facts-v1.json` is unchanged and remains the legacy shape. A second valid
vector, `vectors/valid/device-facts-extended-v1.json`, carries both members with two profiles of
different scope. Both are mirrored into `typescript/vectors/`. The conformance test validates both
against the schema. Each language's decoder tests prove: the legacy vector decodes with both
members absent, the extended vector decodes, an explicit `null` for either member is refused, an
unknown grant state is refused, and a duplicate `(scope, uuid)` pair is refused.

## Exclusions and release consequences

This batch does not add a probe, an enumeration, a console view, a source attribution rule, a
PPPC payload, an MDM ProfileList mapping, a new hash revision or a new schema ID. It does not
change any other record. Schema, limits, generated constants, strict decoders, vectors, the package
artifact and the release archive move together in one immutable protocol revision;
`just release-prepare` refreshes the checksums after all released inputs are present. The three
consumers are repinned only after that revision lands, in the order protocol, agent core, then
both products.
