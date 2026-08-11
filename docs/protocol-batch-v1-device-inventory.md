# Protocol batch: v1 device inventory

Frozen 2026-08-11. Consumers: `brewmdm/control-plane` and `brewmdm/macos-agent`, pinned in lockstep to the single revision produced by this batch.

This document freezes the remaining three wire seams needed by the current product backlog. It is the authority for the records, vocabularies, null semantics, and bounds below. No backwards compatibility is owed before v1.

## 0. Batch rules

1. All three seams land in one protocol revision and both consumers move once.
2. Objects are closed and reject unknown members. Enumerations are closed. A fact the endpoint cannot read is explicit `null`, never an empty string or a guess.
3. Every numeric bound is sourced from the seam's `*-limits.v1.json` file and enforced by all three strict decoders.
4. Strings are bounded by UTF-8 bytes, not code-point count. Overflow is refusal, never truncation.
5. The records carry observations and data. They confer no trust or authority.

## 1. Device facts

New files: `schema/device-facts.v1.schema.json` and `schema/device-facts-limits.v1.json`.

`DeviceFactsV1` is one closed observation with `hashRevision`, `collectedAt`, and four required nested records:

- `operatingSystem`: `name` (`macOS`), `version`, and `build`;
- `hardware`: nullable `modelIdentifier`, `marketingName`, `chip`, `physicalMemoryBytes`, `storageCapacityBytes`, `storageFreeBytes`, and `serialNumber`, plus `architecture` (`arm64 | x86_64`);
- `runtime`: nullable `uptimeSeconds`, `lastBootAt`, `locale`, and `timeZone`;
- `security`: nullable booleans `systemIntegrityProtectionEnabled`, `fileVaultEnabled`, `gatekeeperEnabled`, and `firewallEnabled`; nullable `secureBoot` (`full | medium | none`); and nullable `xprotectVersion`.

OS version, build, model, chip, locale, time-zone, serial, and XProtect strings use purpose-specific UTF-8 bounds. Byte quantities and uptime use unsigned JSON integers capped at the limits-file maxima. When present, free storage may not exceed capacity, and `collectedAt` may not precede `lastBootAt`.

Serial number is deliberately included as device inventory. No field admits a path, hostname, network address, username, credential, or arbitrary extension property.

## 2. Custom attribute definition and value channel

New files: `schema/custom-attributes.v1.schema.json` and `schema/custom-attributes-limits.v1.json`.

Two closed records share one schema:

- `CustomAttributeDefinitionsV1`: `hashRevision`, monotonic `revision`, `issuedAt`, and unique `definitions`. A definition has a stable UUID `definitionId`, bounded `name`, and `valueType` from `string | integer | boolean | date-time`.
- `CustomAttributeValuesV1`: `hashRevision`, `collectedAt`, and unique `values`. A value has `definitionId`, repeats the closed `valueType`, and carries `value`. The type discriminator and JSON value must agree. `null` means the endpoint could not produce a value.

The channel permits at most 256 definitions and values per record. Names are at most 128 UTF-8 bytes; string values are at most 16,384 UTF-8 bytes; integers are bounded by the limits file. These are generous enough for operator-defined inventory while keeping ingress, memory, and storage predictable.

Attribute string values are this product's deliberate free-text carve-out. They are **data only**: they may never be identifiers; may never participate in trust, policy, admission, or authorisation decisions; and may never be interpreted as a filesystem path or command.

## 3. Homebrew dependency edges

New files: `schema/homebrew-dependency-edges.v1.schema.json` and `schema/homebrew-dependency-edges-limits.v1.json`.

`HomebrewDependencyEdgesV1` is a closed observation with `hashRevision`, `collectedAt`, and unique formula `packages`. Each package carries its formula identity and two unique identity arrays:

- `declaredDependencies`: dependencies declared by the installed formula metadata;
- `installedDependencies`: the declared dependencies observed installed at collection time.

An identity is a closed formula identity (`tap`, explicitly nullable, plus `token`). The report is bounded to 4,096 packages and each array to 256 edges per package. Token and tap strings use the limits-file UTF-8 bounds. The two arrays are separate so the control plane can compute both dependency and dependent counts without guessing whether an absent package was merely declared or actually installed.

This is inventory graph data only. It does not express version constraints, ordering, optionality, build/test dependencies, execution plans, or permission to mutate packages.

## 4. Hash revisions and generation

The new records introduce, without changing existing inventory hashes:

- `brewmdm.device-facts/v1`;
- `brewmdm.custom-attribute-definitions/v1` and `brewmdm.custom-attribute-values/v1`;
- `brewmdm.homebrew-dependency-edges/v1`.

The schemas and limits generate deterministic TypeScript, Swift, and Go models/constants. Hand-written strict decoders enforce raw ingress, UTF-8, duplicate-member rejection, exact object members, closed vocabularies, discriminator/value agreement, uniqueness, temporal relationships, and every limits-file bound. Valid and invalid repository vectors are shared conformance evidence.

Because `docs/` and all generated/package surfaces are release inputs, `pnpm release:prepare` must refresh `release/v1.0.0/SHA256SUMS` and the package archive after implementation.

## 5. Deliberately not in this batch

1. **Custom-attribute script execution.** Script content is authority-bearing and must be designed separately: signing unlike the unsigned diagnostics document, non-root execution in the daemon's existing context, bounded runtime, bounded output, and no network. Nothing in this channel is executable.
2. **Collection implementation.** Host APIs, fallback commands, permissions, scheduling, persistence, and upload routing belong to the consumers. A codec round trip does not prove a fact was collected.
3. **Device identity or authentication.** Serial number is an observed inventory fact, not an authentication key, admission claim, or stable protocol identity.
4. **Open-ended security posture.** Only the named booleans, Secure Boot vocabulary, and XProtect version are in v1.
5. **Dependency execution semantics.** No resolver, install order, version constraint, or mutation authority is added.
6. **Paths, hostnames, addresses, usernames, credentials, and command text.** No record has a field for them.
