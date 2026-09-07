# Protocol batch — cask upgrade and Swift null encoding, 2026-09-07

## Status and revision boundary

This document freezes one cut carrying two independent corrections, authorised by Rob on
2026-09-07 after wave 96:

1. **BMA-0078.** The operation contract permits `upgrade` for cask targets, and a cask upgrade
   carries an explicit self-updating policy. Today a cask target is pinned to `uninstall`.
2. **BMA-0077.** Generated Swift emits explicit JSON `null` for every required-and-nullable device
   inventory member. Today Swift's synthesised `Codable` encoder omits them and the strict decoder
   rejects the payload.

The document is the design freeze, not the cut. No payload may claim a changed record until the
schema, generated Go, Swift and TypeScript bindings, strict decoders, conformance vectors, release
archive and full protocol gate land in one immutable revision, and the control plane and macOS agent
then repin that exact revision in lockstep.

**Nothing in this batch changes a payload any deployed component emits today.** The cask upgrade
terms cannot appear until a control plane that can offer one is deployed, and the Swift encoding
correction changes only members the agent already materialises by hand.

## 1. Cask upgrade

### 1.1 What changes

`schema/operation.v1.schema.json`, in both `$defs.operationRequest` and `$defs.operationOffer`, has
an `allOf` clause pinning a cask target to `uninstall`:

```json
{ "if": { "properties": { "target": { "properties": { "kind": { "const": "cask" } } } } },
  "then": { "properties": { "operation": { "const": "uninstall" } } } }
```

`then` becomes `{ "properties": { "operation": { "enum": ["upgrade", "uninstall"] } } }`.

**Cask `install` stays refused, deliberately.** The settings-loss reason below is an upgrade
concern and never applied to install. Install is refused because the product does not manage cask
acquisition, which is a separate product decision and is not in this batch.

### 1.2 Why the gate existed, and why one half of it can go

Two independent reasons put the gate there, and only one of them is addressable.

**Settings loss.** Without Full Disk Access, Homebrew turns a cask upgrade into delete and
reinstall. macOS reads that as an uninstall and discards Dock position, notification settings and
login items. That is BMA-0062's premise. Wave 95 delivered Full Disk Access to the exact signed
daemon through the PPPC profile and observed the grant land, so the condition the gate protected
against is now addressable rather than permanent.

**The proof still has to be produced.** BMA-0062 AC1 and AC4 must show settings survive an in-place
upgrade on a real endpoint. This batch lifts the *contract* gate so that work can be built and
proved; it does not authorise a product release that offers cask upgrades. If the proof fails, the
gate returns and this document is superseded rather than amended.

**The offline mirror refusal is a different reason and stays.**
`docs/protocol-batch-2026-08-17-homebrew-mirror-coordinates.md` makes materialisation and endpoint
operation formula-bottle-only and refuses a cask request atomically, because casks are not bottled
and cannot be mirrored. That record has `"packageKind": "formula"` as an exact constant and no cask
mode, so it is unaffected by this change. The refusal must not come to rest on the operation
schema's cask gate: it needs its own test, which BMA-0078 AC2 owns.

### 1.3 The self-updating policy

Homebrew's `brew upgrade --cask` skips casks whose applications update themselves unless it is given
`--greedy`. Both behaviours are legitimate fleet policy. Leaving self-updating applications alone
avoids fighting their own updater; taking them avoids a fleet that silently never upgrades. Nothing
in the contract distinguishes a cask with real versioning from an application that updates itself:
`$defs.reference` carries only `kind` and `identity`. Inferring which casks are well behaved would
be new design and is not attempted.

So the choice is made explicit on the operation rather than guessed:

```json
"caskUpgradePolicy": { "enum": ["skip-self-updating", "include-self-updating"] }
```

| Value | Meaning | Homebrew invocation |
|---|---|---|
| `skip-self-updating` | Leave a cask alone when its application manages its own updates | `brew upgrade --cask <identity>` |
| `include-self-updating` | Upgrade it anyway | `brew upgrade --cask --greedy <identity>` |

`caskUpgradePolicy` is added to the `properties` of `operationRequest` and `operationOffer` and is
**not** in either top-level `required` list. A second `allOf` clause makes it required exactly when
the operation is a cask upgrade and forbidden otherwise:

```json
{ "if": { "required": ["target", "operation"],
          "properties": { "target": { "required": ["kind"],
                                      "properties": { "kind": { "const": "cask" } } },
                          "operation": { "const": "upgrade" } } },
  "then": { "required": ["caskUpgradePolicy"] },
  "else": { "not": { "required": ["caskUpgradePolicy"] } } }
```

There is no default. A cask upgrade with the member absent is invalid, and a formula operation or a
cask uninstall carrying the member is invalid. An operator who has not chosen has not made a cask
upgrade, which is the point: this contract cannot express a silent default, so no consumer can
acquire one by accident.

### 1.4 Digest consequence

`caskUpgradePolicy` sits inside `operationOffer`, so it enters the offer digest preimage through
`OperationOfferDraftV1` and its canonical encoding in all three languages. Two offers that differ
only in this member have different `offerDigest` values, which is correct: they are different
instructions to the endpoint. `requestDigest` gains the member on the request side for the same
reason.

### 1.5 Consumer disposition

| Consumer | Disposition |
|---|---|
| `brewmdm-control-plane` | In scope for the repin. It must not offer a cask upgrade until BMA-0062 AC1 and AC4 pass; the contract permitting it is not authority to emit it. |
| `brewmdm-macos-agent` | In scope for the repin. `HomebrewContainmentScheduledInvocation` maps casks to `uninstall` only and has no upgrade branch at all, so the executor path is new work under BMA-0078 AC3, not part of this cut. |
| `brewmdm-agent-core` | Repinned in lockstep. Reads no operation record; the repin proves it compiles, nothing more. |
| Offline mirror records | Unaffected. `homebrew-mirror-configuration:v1` pins `packageKind` to the constant `formula` and has no cask mode. Re-validated by its own conformance vectors. |

## 2. Swift null encoding

### 2.1 The defect

Swift's synthesised `Codable` encoder omits a `nil` optional rather than encoding `null`. Every
device inventory member that the schema marks required-and-nullable is generated as a Swift optional,
so a `nil` produces an absent key and the strict decoder rejects the whole record:
`go/protocol/device_inventory.go` uses `exactObject`, which requires the key to be present.

Wave 94 hit this on configuration profiles and worked around it in
`brewmdm-macos-agent/Sources/BrewMDMReportingTransport/DeviceFactsReportClient.swift`, which
re-materialises the three profile members by hand through `JSONSerialization` before sending.

### 2.2 Scope is wider than the workaround

BMA-0077 names configuration profiles because that is where the rejection was observed. The same
generated pattern covers three sibling structures, and the strict decoder requires their keys too.
Fixing only the observed one would leave the identical defect in place, latent until any of those
members is `nil`, so the correction covers the whole family:

| Structure | Members that must encode as `null` when nil |
|---|---|
| `ConfigurationProfileV1` | `displayName`, `organization`, `installedAt` |
| `DeviceHardwareV1` | `modelIdentifier`, `marketingName`, `chip`, `physicalMemoryBytes`, `storageCapacityBytes`, `storageFreeBytes`, `serialNumber` |
| `DeviceRuntimeV1` | `uptimeSeconds`, `lastBootAt`, `locale`, `timeZone` |
| `DeviceSecurityV1` | `systemIntegrityProtectionEnabled`, `fileVaultEnabled`, `gatekeeperEnabled`, `firewallEnabled`, `secureBoot`, `xprotectVersion` |
| `HomebrewFormulaIdentityV1` | `tap` |

**Absent and null stay distinct.** Two members are genuinely optional and must keep being omitted
when nil, not encoded as null: `DeviceFactsV1.configurationProfiles` and
`DeviceSecurityV1.daemonPrivacyGrants`. Both carry `omitempty` in the generated Go and are optional
rather than nullable in the generated TypeScript, and the strict decoder lists them under
`exactObjectOptional`'s optional set. The generated Swift uses `encodeIfPresent` for exactly these
two and `encode` for everything above.

### 2.3 What is emitted

`scripts/generate-device-inventory.mjs` gains an explicit `encode(to:)` on each affected structure.
The synthesised `init(from:)` already decodes both `null` and absent into `nil` and is unchanged, so
decoding is unaffected in both directions.

### 2.4 Consumer disposition

| Consumer | Disposition |
|---|---|
| `brewmdm-macos-agent` | In scope for the repin. The `DeviceFactsWireEncoder` workaround is removed only after a wire regression proves the strict round trip, which is BMA-0077 AC3 and is not claimed by this cut. |
| `brewmdm-agent-core` | Repinned in lockstep. Owns the collectors that populate these structures; the repin proves it compiles against the corrected encoding. |
| `brewmdm-control-plane` | Decoder side only, and unchanged. The Go strict decoder already required these keys; that requirement is what the defect violated. |
| TypeScript bindings | Unchanged. TypeScript has no absent-versus-null ambiguity here: nullable members are `T \| null` and optional members carry `?`. |

## 3. Deliberately not in this batch

- Cask `install`. Refused before and after, for a reason unrelated to settings loss.
- Any way to tell a versioned cask from a self-updating one. That is new design and
  `caskUpgradePolicy` exists precisely because the contract cannot make that distinction.
- A default for `caskUpgradePolicy`. The contract cannot express one.
- Weakening the offline mirror's cask refusal, or moving it onto this schema.
- Removing the agent's `DeviceFactsWireEncoder` workaround, which waits on its own regression.
- Any bound change. No `*-limits.v1.json` file is touched.
