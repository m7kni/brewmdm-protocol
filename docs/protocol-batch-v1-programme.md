# Protocol batch: v1 product programme seam lock-in

Frozen 2026-08-10. Consumers: `brewmdm/control-plane` and `brewmdm/macos-agent`, both pinned in lockstep on the single revision this batch produces.

This document freezes **four seams in one cut**, so the implementation waves that follow code against locked contracts. It is the authority for those four contracts. Where this document and an issue body disagree, **this document wins** — post the correction on the issue rather than diverging.

Tracker: `brewmdm/control-plane#62`.

## 0. Rules for this batch

1. **One cut.** All four seams land in a single protocol revision. Both consumers bump their pin once.
2. **Closed vocabularies only.** Every enum here is closed. No free text, no filesystem paths, no origins, no credential or manifest material.
3. **No backwards compatibility is owed before v1.** No endpoint predating this cut needs to be supported.
4. **Bounds live in a `*-limits.v1.json` file** and are asserted literally by the generator, matching the existing pattern.
5. **The endpoint re-validates everything.** Every vocabulary frozen here is compiled into the agent, and the agent refuses anything outside it regardless of what the control plane sent. This is the property that makes a closed vocabulary a security control rather than documentation.
6. **If a seam here is wrong, say so and fix the seam.** Do not implement around it silently. Two of the three seams frozen for wave 11 were wrong in ways only implementation exposed; that is expected and is why this rule exists.

---

## 1. Inventory licence

Consumer issues: `control-plane#65`, `macos-agent#51`.

### What changes

`schema/homebrew-inventory-content.v1.schema.json`, `$defs.formula`: add a **required** property `license`.

```json
"license": { "oneOf": [ { "$ref": "#/$defs/scalarText" }, { "type": "null" } ] }
```

- `null` means **upstream states no licence**. It does not mean collection failed — a collection failure refuses the snapshot, it does not report null.
- The value is an **SPDX expression string, stored verbatim**. It may be compound (`Apache-2.0 OR MIT`, `MIT AND BSD-3-Clause`). It is **not** parsed into an enum on the wire; SPDX expressions are compositional and an enum would silently drop every compound case. Normalisation happens control-plane side, where it can be revised without another cut.
- **`$defs.cask` does not gain this property.** Casks upstream carry no SPDX licence. Consumers switch on `identity.kind` and must not expect the key on a cask. Adding a structurally-null field to casks was considered and rejected: a key that is always null is noise that invites a consumer to treat unknown as stated.

### Bound

New key in `schema/protocol-limits.v1.json`:

```json
"licenseExpressionUtf8Bytes": 255
```

A value exceeding the bound is a **refusal with a typed cause**, never a truncation. Truncating an SPDX expression changes its legal meaning, which makes a silent truncation a wrong answer to a compliance question rather than a cosmetic defect.

### The hash-revision consequence — read this before implementing

Both content schemas carry a `hashRevision` const identifying the shape the content hash was computed over. Changing the shape without changing the marker leaves two different shapes claiming one revision, and every downstream integrity check silently compares incomparable things.

**Therefore, in this cut:**

- `homebrew-inventory-content.v1` `hashRevision` const becomes `brewmdm.homebrew-inventory-content/v1.1`
- `homebrew-inventory-content.v2` `hashRevision` const becomes `brewmdm.homebrew-inventory-content/v2.1` — v2 embeds v1 as `installed`, so its content changed too

**Snapshots already stored bearing the old revisions remain valid historical evidence and must never be re-validated against the new schema.** If the control plane re-validates stored snapshots on read today, that is a finding to **report on `control-plane#65`**, not to work around by leaving the const unchanged.

---

## 2. Brew command telemetry

Consumer issues: `control-plane#66`, `macos-agent#52`.

New files: `schema/brew-command-telemetry.v1.schema.json`, `schema/brew-command-telemetry-limits.v1.json`.

### The shared subcommand vocabulary

Frozen here once and used by **both** this seam and the command runner in §3. Closed, 35 terms:

```
analytics, autoremove, cleanup, commands, config, deps, desc, doctor, fetch,
gist-logs, home, info, install, leaves, link, list, log, migrate, missing,
outdated, pin, postinstall, reinstall, search, services, tap, tap-info,
uninstall, unlink, unpin, untap, update, upgrade, uses, other
```

`other` is the catch-all. **When a subcommand maps to `other`, the observed text is discarded — never stored, never transmitted.** That is the whole privacy property of this stream; an implementation that keeps the text "just for debugging" has defeated it.

Generated type name: `BrewMDMBrewSubcommand` (Swift), `BrewSubcommandV1` (Go/TypeScript), following the existing generator conventions.

### The argument shape vocabulary

Closed, 5 terms. Deliberately coarse — a count would be a cardinality dimension, and argument text is out of the question.

```
none, single-package, multiple-packages, flags-only, mixed
```

### Payload

```json
{
  "hashRevision": "brewmdm.brew-command-telemetry/v1",
  "windowStartedAt": "<rfc3339>",
  "windowEndedAt": "<rfc3339>",
  "truncated": true,
  "counters": [
    {
      "subcommand": "install",
      "argumentShape": "single-package",
      "invocationCount": 12,
      "lastRunAt": "<rfc3339>"
    }
  ]
}
```

All properties required, `additionalProperties: false`. `windowEndedAt > windowStartedAt`. `invocationCount >= 1` — a zero-count record is not reported.

`truncated` is **required and explicit**, never inferred from the array length. Same discipline as the `failure` field frozen in the previous batch: the pairing rule is the contract, not a convention.

### Bounds

```json
{
  "formatVersion": 1,
  "protocolVersion": 1,
  "outerIngressBytes": 16384,
  "nestingDepth": 4,
  "aggregateJsonNodes": 1024,
  "maximumCounterRecords": 128,
  "minimumWindowSeconds": 300,
  "maximumWindowSeconds": 86400
}
```

Overflow past `maximumCounterRecords` sets `truncated: true` and drops the **lowest-count** records, keeping the highest. Dropping the tail preserves the signal an operator actually looks at.

### What is not in it

No usernames. No paths. No environment values. No exit status. No output. No package identities — inventory already reports those, and duplicating them here would let this stream reconstruct per-user install history, which is a materially more invasive thing than counting subcommands.

---

## 3. Widened command vocabulary

Consumer issues: `control-plane#80`, `macos-agent#53`.

`schema/operation.v1.schema.json` today permits `install | upgrade | uninstall` over `formula | cask`. This adds a second, distinct request kind for non-package-lifecycle commands. **The existing three are untouched** — they keep their own shape, their own privilege path and their own tests.

### Permitted subcommands

A **subset** of the §2 vocabulary. Sixteen terms, split by whether they mutate:

**Read-only (10):** `config`, `deps`, `doctor`, `info`, `leaves`, `list`, `outdated`, `search`, `tap-info`, `uses`

**Mutating (6):** `cleanup`, `link`, `unlink`, `pin`, `unpin`, `update`

The split is **carried explicitly on the wire as a required `mutating` boolean**, not derived by the consumer. Both sides validate that the boolean matches the frozen table above — a request whose `mutating` flag disagrees with the table is refused. Carrying it explicitly and checking it means a consumer that has drifted fails loudly instead of quietly running a mutating command down a read-only path.

`install`, `upgrade`, `uninstall`, `reinstall`, `tap`, `untap`, `autoremove`, `services`, `fetch`, `migrate`, `postinstall` are **excluded**. The first three already have their own typed operation. The rest change trust, package or service state in ways that deserve their own contract and their own hearing, not inclusion by convenience.

### CORRECTION 2026-08-10 — the first version of this section was wrong

The wave-13 P-3 lane parked here and was **right to**. What this section originally froze was a
free-floating four-field object, which left the transport entirely undefined. Two specific errors:

- It said `packageArguments` uses "the existing identity definitions", meaning `formulaIdentity` /
  `caskIdentity`. **Those live in the inventory content schema, not in `operation.v1`.** This schema's
  package representation is `$defs.reference` — a `kind` enum plus one path-shaped `identity` string.
- It ignored that **the operation chain is single-target throughout.** `target` is a required
  `reference`, not an array, and an array of up to 32 arguments fits nowhere in it.

Corrected below. **The corrected freeze is what implementation follows; the paragraphs above about
the vocabulary and the read-only/mutating split still stand unchanged.**

### The transport — a parallel record family, sharing the whole downstream chain

Verified by reading the schema: **only two of the nine records carry `operation` and `target`** —
`operationRequest` and `operationOffer`. Everything after them (`operationAcknowledgementRequest` and
its receipt, `operationStartRequest` and its receipt, `operationOutputChunk` and its receipt,
`operationResult` and its receipt, `operationFailureRequest` and its receipt, `operationJournalRecord`)
is keyed purely by `operationId`, `deliveryAttemptId` and `offerDigest`, and carries neither.

**So this seam adds exactly two records and reuses the entire downstream chain unchanged.**

Add `$defs.commandRequest` and `$defs.commandOffer`, mirroring their operation counterparts field for
field, with these differences and no others:

| | `operationRequest` / `operationOffer` | `commandRequest` / `commandOffer` |
|---|---|---|
| `schemaId` | `…:operation-request:v1` / `…:operation-offer:v1` | `…:command-request:v1` / `…:command-offer:v1` |
| `operation` | enum `install \| upgrade \| uninstall` | replaced by `subcommand` + `mutating` |
| `target` | required `reference` | required `reference \| null` |
| `flags` | — | required, empty array only |

Everything else — `protocolVersion`, `operationId`, `targetSnapshotDigest`, `creator`, `createdAt` on
the request; `deliveryAttemptId`, `requestDigest`, `targetBinding`, `policyIdentity`, `offeredAt`,
`leaseExpiresAt`, `offerDigest` on the offer — is **identical in name, type and requiredness**. Do not
improve on them.

Rules that follow, all of which need a vector:

- **`target` is required and explicitly null**, never omitted, matching the house pattern already used
  for `failure` and `pinnedVersion`. Zero-or-one argument: `config`, `doctor`, `list`, `outdated`,
  `leaves`, `update`, `cleanup`, `link`, `unlink`, `pin`, `unpin`, `search`, `tap-info` carry null or a
  value as makes sense; `info`, `deps`, `uses` carry a value. There is no array in v1.
- **One shared `operationId` space.** A command and a package operation must never be able to claim the
  same id, because every downstream record is keyed by `operationId` alone and would otherwise be
  ambiguous. UUIDs give this for free — the requirement is that the control plane allocates command ids
  from the same space, not a second one.
- **`requestDigest` on a command offer is the digest of the `commandRequest`**, computed the same way.

### Reusing the downstream chain: the state-digest question, answered

`operationStartRequest` requires `preStateDigest`, and `operationResult` requires `postStateDigest` and
`containmentReportDigest`. Those are package-state concepts, and a read-only command changes no state.

**Frozen: the endpoint supplies the same state digests for a command as for a package operation.** It
already collects exactly this — `HomebrewInventoryAuthoritativeStateCollector` exists and is used by
the containment executor. Nothing new is needed.

This is better than the alternative, not merely cheaper. For a read-only subcommand it means
`preStateDigest == postStateDigest`, which is **positive evidence that the command changed nothing** —
and the control plane may assert that equality for the ten read-only subcommands and reject a result
that violates it. Making these fields nullable for commands was considered and rejected: it would
weaken a required field across records that three repositories strictly decode, in order to discard a
property worth having.

### `flags`

**The v1 flag vocabulary is empty.** The field exists so that adding flags later is a vocabulary
widening rather than a shape change, but no value validates in this revision, and both sides must
reject a non-empty array.

This is deliberate. A per-subcommand flag matrix is a large surface to get right, several Homebrew
flags are trust-affecting (`--force`, `--no-quarantine`, `--greedy` all change what gets installed or
how it is verified), and none of it is needed for the troubleshooting case the runner exists to serve.
Widen it later against evidence of what is actually wanted.

---

## 4. Brew configuration bundle

Consumer issues: `control-plane#78`, `macos-agent#54`.

New files: `schema/brew-configuration.v1.schema.json`, `schema/brew-configuration-limits.v1.json`.

### The variable vocabulary

Closed and typed. **Thirteen** settings in v1, chosen because none of them affects where artefacts come from or whether they are verified:

| Name | Type | Bound |
|---|---|---|
| `HOMEBREW_NO_ANALYTICS` | boolean | — |
| `HOMEBREW_NO_AUTO_UPDATE` | boolean | — |
| `HOMEBREW_NO_INSTALL_CLEANUP` | boolean | — |
| `HOMEBREW_NO_INSTALL_UPGRADE` | boolean | — |
| `HOMEBREW_NO_ENV_HINTS` | boolean | — |
| `HOMEBREW_DISPLAY_INSTALL_TIMES` | boolean | — |
| `HOMEBREW_VERBOSE` | boolean | — |
| `HOMEBREW_BAT` | boolean | — |
| `HOMEBREW_NO_COLOR` | boolean | — |
| `HOMEBREW_NO_EMOJI` | boolean | — |
| `HOMEBREW_AUTO_UPDATE_SECS` | integer | 60 … 604800 |
| `HOMEBREW_CLEANUP_MAX_AGE_DAYS` | integer | 0 … 365 |
| `HOMEBREW_DOWNLOAD_CONCURRENCY` | integer | 1 … 16 |

### Explicitly excluded from v1, with the reason

**Trust-affecting** — these change where bytes come from or whether verification happens, and belong in their own cut with their own capability: `HOMEBREW_ARTIFACT_DOMAIN`, `HOMEBREW_BOTTLE_DOMAIN`, `HOMEBREW_API_DOMAIN`, `HOMEBREW_NO_INSTALL_FROM_API`, `HOMEBREW_CURL*`, `HOMEBREW_NO_SANDBOX`, `HOMEBREW_DEVELOPER`, `HOMEBREW_NO_VERIFY_ATTESTATIONS`.

The domain variables are exactly what `control-plane#85` (bottle mirror) will need. That is the right time to cut them, alongside the trust argument they require — not now, on the assumption that they will be useful.

**Secret-valued** — `HOMEBREW_GITHUB_API_TOKEN` and anything else carrying a credential. This bundle **persists to disk on the endpoint**; the secret-configuration mechanism (`control-plane#79`) exists precisely because such values must not. Excluding them here is what makes that separation real.

**Policy-shaped** — `HOMEBREW_FORBIDDEN_LICENSES`, `HOMEBREW_FORBIDDEN_FORMULAE` and similar. These are enforcement, and enforcement in this product is signed policy evaluated offline (`control-plane#77`). Two enforcement paths for one rule is how they drift apart.

### Payload

```json
{
  "hashRevision": "brewmdm.brew-configuration/v1",
  "revision": 1,
  "issuedAt": "<rfc3339>",
  "settings": [
    { "name": "HOMEBREW_NO_ANALYTICS", "value": true },
    { "name": "HOMEBREW_AUTO_UPDATE_SECS", "value": 3600 }
  ]
}
```

All required, `additionalProperties: false`. `revision` is a monotonic integer. Each `name` appears **at most once**; a duplicate name refuses the whole bundle. `value` is `boolean | integer` and must match the declared type for that name — checked on both sides.

### Bounds

```json
{
  "formatVersion": 1,
  "protocolVersion": 1,
  "outerIngressBytes": 4096,
  "nestingDepth": 4,
  "aggregateJsonNodes": 128,
  "maximumSettingRecords": 13
}
```

`maximumSettingRecords` equals the vocabulary size on purpose — the bundle cannot exceed one entry per known setting.

Application on the endpoint is **all or nothing**. A bundle with any invalid name, type or duplicate is refused whole with a typed cause; a half-applied configuration is a state nobody designed.

---

## 5. Deliberately not in this batch

Each of these was considered and left out for a stated reason. **Do not add them because they seem adjacent.**

1. **Tap facts.** Already present — `homebrew-inventory-content.v1` defines `tap` and `nullableTap`, and `formulaIdentity` requires `tap`. `control-plane#76` is policy and console work with no protocol component.
2. **Vulnerability findings.** Derived server-side from inventory the control plane already holds. The endpoint has no part in it, so the whole of Phase 3 needs no protocol.
3. **Runner flag vocabulary.** Frozen empty; see §3.
4. **Trust-affecting and secret-valued brew variables.** See §4.
5. **Application usage frequency.** Watching which installed applications a person launches, and how often, is a different and far more invasive signal than counting `brew` subcommands. It is not in §2 and must not be added without an explicit decision from Rob.
6. **External identity and device-metadata records.** Control-plane-side integrations; the endpoint neither produces nor consumes them.
7. **Brewfile as a wire format.** It compiles to a policy revision (`control-plane#75`); the existing policy contract carries it.
8. **Diagnostics level distribution to the containment and root-helper processes.** This is what `macos-agent#42` parked on twice. It is **intra-endpoint IPC between sibling processes, not a wire contract**, so it does not belong in this batch. Its seam is frozen on `macos-agent#42` itself.

---

## 6. Order of work

1. Schemas and limits files for all four seams.
2. Generator changes, with every new vocabulary asserted **literally** in the generator so a schema edit that drops a term fails the build rather than silently narrowing an enum.
3. Generated Go, Swift and TypeScript.
4. Hand-written strict decoders per language, including the pairing rules: `mutating` against the frozen table, `value` against the declared type, `truncated` explicit, at-most-once setting names.
5. Conformance vectors — valid and invalid — for each seam. Every refusal rule above needs an invalid vector that proves it refuses.
6. `pnpm release:prepare` and `pnpm package:prepare`, then the full gate **from the repository root**, not from `typescript/`.
7. One commit, exact-SHA CI green, then both consumer pins bumped.

### Traps that have already cost real time on this repo

- **Run the gate from the repository root.** Running `pnpm check` inside `typescript/` exits 0 having covered only the TypeScript sub-gate. This has produced a false green.
- **Release-archive staleness** presents as `Error: release checksum manifest is stale`. Fix with `pnpm release:prepare`; add `pnpm package:prepare` when `dist` changes.
- **New dist files must be added to `expectedPackageEntries`** in `scripts/package-artifact.mjs`, or packaging fails with `package artifact contains unexpected entries`.
- **`control-plane/.github/workflows/ci.yml` pins the protocol SHA in eleven places.** A pin bump that misses them turns CI red on four Go jobs. Do not use `rg -r` to find them — `-r` is `--replace`, not `--recursive`, and it has silently returned nothing on this exact search three times. Use `rg -l -F <sha>` and read the file list.
