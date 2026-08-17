# Frozen seams — the 2026-08-10 v1 batch

Three filed issues each wanted something on the wire. A protocol revision is immutable and pinned by
SHA in both consumers, so cutting them one at a time costs a full lockstep round each. Cutting them
together only saves anything if the seams are decided **before** any consumer codes against them:
three additions landing together, one of them wrong, means re-cutting all three across three
repositories.

This document is that decision. It is the frozen contract. Everything in §2 and §3 is settled and a
consumer lane may code against it without asking; everything in §5 is deliberately absent and says
why.

| Issue | Wants | Verdict |
| --- | --- | --- |
| `control-plane#57` | An update failure that an admin can see and attribute | **In this cut** — §2 |
| `macos-agent#42` | Central log-level configuration | **In this cut** — §3 |
| `macos-agent#22` | Asks 4, 5, 6 — do they need protocol at all? | **Checked; mostly no** — §4 |

Supersedes nothing. Adds two things to the wire and answers one question.

---

## 1. Rules this batch obeys

Carried from the standing constraints, restated because every decision below is measured against
them:

- **Closed vocabulary only.** No free text, no paths, no origins, no version strings, no credential
  or manifest material on any new field.
- **Reuse `BrewMDMEndpointLogCause` rather than inventing a second vocabulary for the same concepts.**
  Every cause string in §2.2 is a verbatim `BrewMDMEndpointLogCause.value` or is added to that enum
  in the same change, so there is exactly one endpoint-update failure vocabulary and both the local
  log line and the wire report draw from it.
- **Numeric bounds live in a `*-limits.v1.json` file and nowhere else.**
- **No device identifier on any new document.** The authenticated device is always derived from the
  session digest, exactly as `terminalOutcomeRequest` already does.
- **Diagnostics are never a gate.** A device that cannot report must still update, and must still
  fail closed.
- **This is not a log-shipping channel.** That is `macos-agent#43`, out of scope by decision. The
  test is structural, not aspirational: §2.3 carries **one overwritable state per assignment**, not a
  sequence, and the endpoint gains no durable queue.

---

## 2. `control-plane#57` — endpoint-update failure visibility

### 2.0 What is actually broken

Two distinct holes, and the second is the one that cost a day.

**Case 1.** `EndpointUpdateTerminalOutcomeComposition.compose()` reports `applied` or `failed`, and
`TerminalOutcomeV1` has exactly those two values. An admin reads "3 devices failed" and cannot tell a
Gatekeeper rejection from a rollback-floor refusal, so cannot tell *this release is broken* from
*those three Macs are broken*.

**Case 2.** A terminal outcome is only composed **from a staged package**. Every refusal before
staging produces no report at all — the assignment sits at `assigned`, which is what a Mac that has
not checked in yet also looks like. `macos-agent#47` is exactly this: one device refusing a manifest
every 300 seconds for a day, saying so only in a local unified log nobody could read remotely.

### 2.1 The thing that makes this cheap

The endpoint already computes the answer. `BrewMDMEndpointUpdatePollDiagnostic` maps every swallowed
poll failure to a `(stage, cause, digest)` triple drawn from closed vocabularies, and the mapping is
already total. Nothing new has to be *derived*; it has to be *carried*.

So the protocol change is: promote `BrewMDMEndpointLogStage` and the endpoint-update subset of
`BrewMDMEndpointLogCause` to wire types, and add two places to put them.

### 2.2 The closed vocabularies

Both live in `schema/endpoint-update-delivery.v1.schema.json`, both are used by the terminal outcome
and by the refusal report. **One vocabulary, two carriers.**

#### `failureStage` — where the refusal happened (12 values)

```
receipt-drain  terminal-reconcile  staging       staged-read
receipt-read   admission           download      assessment
stage-write    acknowledgement     rollback-authorization      apply
```

Eleven of these are `BrewMDMEndpointLogStage` verbatim. `apply` is new and is added to
`BrewMDMEndpointLogStage` in the same macos-agent change, because the apply job is a stage of the
same pipeline and having it on the wire but not in the log would be the second vocabulary this
document exists to prevent.

**`session` and `resolve` are deliberately absent.** A refusal at either of those stages is a refusal
the endpoint cannot report, because it has no authenticated session or no manifest to attribute the
report to. A vocabulary that can express "I could not talk to you" in a document sent *to* you is a
vocabulary with dead values in it. Device unreachability is already visible through
`deviceliveness.RecordAuthoritativeActivity` and `last_seen_at`; it does not need a second channel.

#### `failureCause` — why (24 values)

Admission guards, verbatim from `BrewMDMEndpointLogCause` (9):

```
manifest-undecodable        trust-root-unknown          signature-mismatch
package-identifier-mismatch developer-team-mismatch     agent-version-out-of-range
macos-version-out-of-range  manifest-expired            rollback-directive-mismatch
```

Staging and delivery, verbatim (9):

```
manifest-rejected   rollback-floor      rollback-source-absent
package-rejected    assessment-rejected staged-package-conflict
receipt-conflict    invalid-manifest-identifier          persistence
```

Transport, verbatim (3):

```
transport-failure   invalid-response    invalid-request
```

Apply — **new, added to `BrewMDMEndpointLogCause` in the same change** (2):

```
apply-attempts-exhausted    installer-failed
```

These two are exactly the two sites in `EndpointUpdateApplyComposition.runOnce()` that write an
`EndpointUpdateApplyFailureDrop`: attempts exhausted before the installer runs, and `/usr/sbin/installer`
exiting non-zero on the last permitted attempt. There is no third. Nothing else in the apply job
produces a terminal `failed` — see §5.4 for what that means and why it is not fixed here.

Catch-all (1):

```
unclassified
```

Deliberate, and total. An `unclassified` on the wire is itself a finding: some error escaped the
closed vocabulary. Same contract as the log line.

#### `http-status` is not on the wire

`BrewMDMEndpointLogCause` has `httpStatus(UInt16)`, spanning 100–599. It is **not** promoted. A
500-value vocabulary is not a closed vocabulary in any useful sense, and every HTTP status the update
path sees arrives from the same server the report would be sent to. Transport failures collapse to
`transport-failure` / `invalid-response`. The local log line keeps the precise status; the fleet view
does not need it.

### 2.3 Wire changes

`schema/endpoint-update-delivery.v1.schema.json`, `$defs`:

```jsonc
"failureStage": { "enum": [ /* the 12 above, in the order listed */ ] },
"failureCause": { "enum": [ /* the 24 above, in the order listed */ ] },

"failure": {
  "type": "object",
  "additionalProperties": false,
  "required": ["stage", "cause"],
  "properties": {
    "stage": { "$ref": "#/$defs/failureStage" },
    "cause": { "$ref": "#/$defs/failureCause" }
  }
},

"terminalOutcomeRequest": {
  "type": "object",
  "additionalProperties": false,
  "required": ["manifestId", "outcome", "failure"],
  "properties": {
    "manifestId": { "$ref": "#/$defs/uuid" },
    "outcome": { "enum": ["applied", "failed"] },
    "failure": { "oneOf": [{ "$ref": "#/$defs/failure" }, { "type": "null" }] }
  },
  "oneOf": [
    { "properties": { "outcome": { "const": "applied" }, "failure": { "type": "null" } } },
    { "properties": { "outcome": { "const": "failed" }, "failure": { "$ref": "#/$defs/failure" } } }
  ]
},

"refusalRequest": {
  "type": "object",
  "additionalProperties": false,
  "required": ["manifestId", "stage", "cause"],
  "properties": {
    "manifestId": { "$ref": "#/$defs/uuid" },
    "stage": { "$ref": "#/$defs/failureStage" },
    "cause": { "$ref": "#/$defs/failureCause" }
  }
}
```

`refusalRequest` joins the root `oneOf`. The four request shapes stay mutually exclusive because
every one is `additionalProperties: false` with a distinct `required` set.

**`failure` is required and explicitly null on `applied`**, not omitted. This matches
`resolveResponse`, which already lists every nullable key in `required` and encodes explicit nulls —
so `TerminalOutcomeRequestV1` gets the same hand-written Swift `Codable` treatment
`EndpointUpdateResolveResponseV1` has, rather than `encodeIfPresent`, which would drop the key.

**No new numeric bounds.** Both documents are fixed-shape: one UUID and two enum-valued strings. There
is nothing to bound, so nothing is added to `schema/endpoint-update-limits.v1.json`. Stated
explicitly because "every change touches a limits file" is a habit, and an enum cardinality restated
as a number is a second source of truth for something the schema already fixes.

### 2.4 Generated surface

TypeScript — `typescript/src/endpoint-update-generated.ts`:

```ts
export type EndpointUpdateFailureStageV1 = "receipt-drain" | "terminal-reconcile" | "staging"
  | "staged-read" | "receipt-read" | "admission" | "download" | "assessment" | "stage-write"
  | "acknowledgement" | "rollback-authorization" | "apply";
export type EndpointUpdateFailureCauseV1 = /* the 24, in schema order */;
export interface EndpointUpdateFailureV1 {
  readonly stage: EndpointUpdateFailureStageV1;
  readonly cause: EndpointUpdateFailureCauseV1;
}
export interface EndpointUpdateTerminalOutcomeRequestV1 {
  readonly manifestId: string;
  readonly outcome: EndpointUpdateTerminalOutcomeV1;
  readonly failure: EndpointUpdateFailureV1 | null;
}
export interface EndpointUpdateRefusalRequestV1 {
  readonly manifestId: string;
  readonly stage: EndpointUpdateFailureStageV1;
  readonly cause: EndpointUpdateFailureCauseV1;
}
```

Swift — `swift/Sources/BrewMDMProtocol/Generated/EndpointUpdateV1.swift`:

```swift
public enum EndpointUpdateFailureStageV1: String, Codable, Equatable, Sendable {
  case receiptDrain = "receipt-drain"; case terminalReconcile = "terminal-reconcile"
  case staging; case stagedRead = "staged-read"; case receiptRead = "receipt-read"
  case admission; case download; case assessment; case stageWrite = "stage-write"
  case acknowledgement; case rollbackAuthorization = "rollback-authorization"; case apply
}
public enum EndpointUpdateFailureCauseV1: String, Codable, Equatable, Sendable { /* the 24 */ }
public struct EndpointUpdateFailureV1: Codable, Equatable, Sendable {
  public var stage: EndpointUpdateFailureStageV1
  public var cause: EndpointUpdateFailureCauseV1
}
public struct EndpointUpdateTerminalOutcomeRequestV1: Codable, Equatable, Sendable {
  public var manifestId: String
  public var outcome: EndpointUpdateTerminalOutcomeV1
  public var failure: EndpointUpdateFailureV1?          // encoded as explicit null when absent
}
public struct EndpointUpdateRefusalRequestV1: Codable, Equatable, Sendable {
  public var manifestId: String
  public var stage: EndpointUpdateFailureStageV1
  public var cause: EndpointUpdateFailureCauseV1
}
```

Go — `go/endpointupdate/generated.go`:

```go
type FailureStageV1 string
const ( FailureStageV1ReceiptDrain FailureStageV1 = "receipt-drain"; /* … */ FailureStageV1Apply FailureStageV1 = "apply" )
type FailureCauseV1 string
const ( /* the 24 */ )
type FailureV1 struct {
    Stage FailureStageV1 `json:"stage"`
    Cause FailureCauseV1 `json:"cause"`
}
type TerminalOutcomeRequestV1 struct {
    ManifestID string           `json:"manifestId"`
    Outcome    TerminalOutcomeV1 `json:"outcome"`
    Failure    *FailureV1       `json:"failure"`
}
type RefusalRequestV1 struct {
    ManifestID string         `json:"manifestId"`
    Stage      FailureStageV1 `json:"stage"`
    Cause      FailureCauseV1 `json:"cause"`
}
```

Hand-written codecs, alongside the existing ones:

- Go `go/endpointupdate/endpoint_update.go`: `DecodeRefusalRequestV1([]byte) (RefusalRequestV1, error)`;
  `DecodeTerminalOutcomeRequestV1` gains the `failure` field and the applied⇒null / failed⇒present rule.
- TypeScript `typescript/src/endpoint-update.ts`: `decodeEndpointUpdateRefusalRequestV1`, and
  `validTerminalOutcomeRequest` gains the same rule.
- Swift `swift/Sources/BrewMDMProtocol/EndpointUpdateProtocol.swift`:
  `EndpointUpdateProtocolV1.decodeRefusalRequest`, and `decodeTerminalOutcomeRequest` gains `failure`.

The generator's `requireDeliverySchema()` gains `failureStage`, `failureCause`, `failure` and
`refusalRequest` to its exact-keys list, and asserts both enum vocabularies literally — the same way
it already asserts the rollout ring and state vocabularies. **A vocabulary that is not asserted in
the generator can drift silently**, which is the whole reason those assertions exist.

### 2.5 Who consumes it, and how

#### control-plane

**New route**, mounted beside the two that already exist, same authorisation path
(`authorizeEndpointUpdateAgent`), same 204-with-no-body receipt:

```
POST /agent/v1/endpoint-update/refusals   →  204
```

`internal/httpapi/agent_endpoint_update_routes.go` gains `reportRefusal`; the `EndpointUpdateReporter`
interface gains `ReportRefusal(context.Context, endpoint.SessionTokenDigest, update.RefusalReport) error`.

`internal/update` gains:

```go
type RefusalReport struct {
    ManifestID string
    Stage      endpointupdate.FailureStageV1
    Cause      endpointupdate.FailureCauseV1
}
func (service *Service) ReportRefusal(ctx context.Context, digest endpoint.SessionTokenDigest, report RefusalReport) error
```

and `TerminalOutcomeReport` gains `Failure *endpointupdate.FailureV1`.

**Schema.** `endpoint_update_assignments` gains six nullable/defaulted columns:

```sql
last_refusal_stage  text,
last_refusal_cause  text,
refusal_count       bigint NOT NULL DEFAULT 0 CHECK (refusal_count >= 0),
first_refused_at    timestamptz,
last_refused_at     timestamptz,
failure_stage       text,
failure_cause       text
```

(seven; `failure_*` carry the terminal reason, `*_refusal*` the pre-terminal one). Both text pairs
carry `CHECK (… IN (…))` listing the frozen vocabularies verbatim, because that is how every other
closed vocabulary in this schema is enforced. `failure_stage`/`failure_cause` are non-null **iff**
`state = 'failed'`.

`ReportRefusal` semantics — **overwrite, not append**:

- resolves the device from the session digest exactly as `ReportStaged` does;
- requires the reported `manifestId` to equal the device's current assignment manifest, and the
  variant to match; otherwise `ErrConflict`;
- requires `state IN ('assigned', 'staged')`; a terminal assignment rejects with `ErrConflict`,
  matching `#56`'s rule that a finished assignment stops being work;
- sets `last_refusal_stage`, `last_refusal_cause`, `last_refused_at = now`, increments
  `refusal_count`, and sets `first_refused_at` if null;
- does **not** change `state`. A refusal is not a terminal outcome and must not trip the automatic
  halt, which is driven by `applied`/`failed` ratios and is not in question.

**Admin surface.** `loadReleaseSummaries` gains, per ring, a count grouped by `failure_cause` for
terminal failures and by `last_refusal_cause` for stuck assignments, plus a count of assignments with
`state = 'assigned' AND refusal_count > 0` — which is the literal answer to "is this device stuck or
just quiet". Per-device, the fleet view reads the assignment row. **Device identifiers do not become
metric labels**: per-device attribution stays on the row and on traces; anything fleet-sized is
aggregated by cause and ring only.

#### macos-agent

`EndpointUpdateDeliveryClient` gains:

```swift
package func reportRefusal(manifestID: String, stage: EndpointUpdateFailureStageV1, cause: EndpointUpdateFailureCauseV1) async throws
```

built the same way as `reportStaged` — `JSONSerialization` with `.sortedKeys`, then round-tripped
through `EndpointUpdateProtocolV1.decodeRefusalRequest` before sending, so a malformed body is caught
locally.

`BrewMDMEndpointUpdatePollDiagnostic` gains a `wireFailure: EndpointUpdateFailureV1?` projection:
`nil` when the stage is `session` or `resolve`, when the cause is `cancelled`, or when no manifest id
is attributable; otherwise the mapped pair. The existing `record` property is unchanged.

The reporting call sits in `BrewMDMDaemonEndpointUpdateComposition.run()`'s catch, after the existing
`logger.record(…)`. Three rules, all load-bearing:

1. **Best-effort, in-memory, no new durable state.** No new file under `/var/db/brewmdm`. The refusal
   condition is deterministic and recurs on the next 300-second poll, so a dropped report costs one
   cycle and nothing else.
2. **The report's own failure is swallowed and never re-enters the diagnostic.** If reporting a
   `signature-mismatch` fails, the log must still say `signature-mismatch` — not `transport-failure`.
   A reporting path that overwrites the cause it is reporting is worse than no reporting path.
3. **Reporting never affects the poll floor, the fail-closed decision, or `pollAfterSeconds`.**

The apply side: `EndpointUpdateApplyFailureDrop` gains a `cause` field
(`apply-attempts-exhausted` | `installer-failed`) — an agent-local JSON file, not protocol — and
`EndpointUpdateTerminalOutcomeComposition.compose()` carries it into the candidate, which
`reportTerminalOutcome` puts in `failure` with `stage: apply`. An `applied` candidate carries `nil`.

---

## 3. `macos-agent#42` — central log-level configuration

### 3.0 The shape, and where it deviates from the issue

Two deviations, both deliberate, both stated here rather than discovered later.

**Deviation 1: there is no `warn`.** The issue's title says error/warn/info/debug.
`BrewMDMEndpointLogLevel` has exactly `debug`, `info`, `error`, and `BrewMDMEndpointLogEvent.level`
maps every event onto one of those three. A `warn` on the wire would be a level no record can ever
be emitted at — a vocabulary value that is a lie about the system. **The wire vocabulary is
`error | info | debug`, three values, exactly matching the existing enum.** Adding `warn` is a
separate change to `BrewMDMEndpointLogEvent` first, and this document does not make it.

**Deviation 2: it is its own document on its own route, not a field on the update poll.** The issue
asks for it on "the existing poll rather than a new channel". It is fetched from *inside the existing
endpoint-update poll task*, on the same 300-second timer and the same authenticated transport — so
there is no new timer, no new privilege path, no push channel, and operationally it is the existing
poll. But it is a **separate request and a separate document**, because
`EndpointUpdateResolveResponseV1` is the fail-closed update path with a strict `oneOf` over
assignment/rollbackAssignment, and a diagnostics field on it means a diagnostics regression can break
update delivery. Entangling them would be exactly the wrong seam.

### 3.1 The four open questions, answered

**Per-device, per-group, or fleet-wide, and what wins?** → **The wire carries the already-resolved
answer for the authenticated device.** Precedence is a control-plane concern; the endpoint gets one
document and never arbitrates. Server-side v1 is a fleet default plus a per-device override, device
wins. Adding groups later needs no protocol change — this is the same cut `effective-policy` makes,
and the reason its name begins with "effective".

**Signed policy or ordinary configuration?** → **Ordinary configuration, unsigned**, carried over the
device-session-authenticated TLS transport like every other agent route. The justification is that it
grants no authority: it cannot add a record, cannot change what a record contains, cannot cause the
emission of free text, and cannot reach any privileged path. It selects which already-emitted records
the unified log persists. The worst outcome from a forged configuration is a Mac's log verbosity.
That does not warrant a signing epoch, a canonical frame set or a trust root — **and the closed
vocabulary is what keeps it that way**, which is why the schema is `additionalProperties: false` with
nothing but enums and two integers, and why §5.2 refuses to widen it.

**Is `component` independently settable?** → **Yes, all three, always present.**
`BrewMDMEndpointLogComponent` already has `daemon`, `containment`, `root-helper`; they are three
processes with very different volumes, and "turn up the daemon and drown in containment" is the
obvious failure of a single fleet-wide knob. All three keys are required, so the endpoint never
defaults a missing key and there is no precedence logic on the device.

**Default expiry, and who enforces it?** → **The document carries `expiresAt` and the endpoint is
authoritative.** The endpoint reverts to the built-in default when `now >= expiresAt`, when the
document cannot be fetched, and when it cannot be decoded. A control plane that goes away therefore
cannot leave a Mac at `debug` — the failure mode is *always* toward the quiet default. The server
additionally refuses to issue beyond `maximumRaisedLevelSeconds`, so both ends enforce it and neither
relies on the other.

### 3.2 Wire document

New file `schema/agent-diagnostics-configuration.v1.schema.json`:

```jsonc
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:brewmdm:protocol:agent-diagnostics-configuration:v1",
  "title": "BrewMDM agent diagnostics configuration v1",
  "type": "object",
  "additionalProperties": false,
  "required": ["schemaId", "protocolVersion", "levels", "issuedAt", "expiresAt"],
  "properties": {
    "schemaId": { "const": "urn:brewmdm:protocol:agent-diagnostics-configuration:v1" },
    "protocolVersion": { "const": 1 },
    "levels": { "$ref": "#/$defs/levels" },
    "issuedAt": { "$ref": "#/$defs/safeInteger" },
    "expiresAt": { "$ref": "#/$defs/safeInteger" }
  },
  "$defs": {
    "safeInteger": { "type": "integer", "minimum": 0, "maximum": 9007199254740991 },
    "level": { "enum": ["error", "info", "debug"], "default": "info" },
    "levels": {
      "type": "object",
      "additionalProperties": false,
      "required": ["daemon", "containment", "rootHelper"],
      "properties": {
        "daemon": { "$ref": "#/$defs/level" },
        "containment": { "$ref": "#/$defs/level" },
        "rootHelper": { "$ref": "#/$defs/level" }
      }
    }
  }
}
```

`rootHelper` is the JSON key (camelCase, house style, matching `packageSizeBytes` and friends) and
maps to `BrewMDMEndpointLogComponent.rootHelper`, whose raw value is `root-helper`. The mapping is
stated once, here, and asserted in the generator.

**Semantics, frozen.** `levels.X` is the **minimum severity component X emits and persists**, ordered
`error` (most restrictive) → `info` → `debug` (least). The configuration does **not** remap events to
levels; `BrewMDMEndpointLogEvent.level` stays the single source of an event's severity. Raising the
level produces **more records, never richer ones**. Applying `debug` also means configuring the
`uk.brewmdm` subsystem so `debug` is persisted, which is the entire point — a `debug` record macOS
discards is not a diagnostic.

**Default.** `info`, for all three components, when the document is absent, expired, unfetchable or
undecodable. This is what the fleet effectively has today (`info` and `error` persist by default,
`debug` does not), so an unconfigured fleet behaves exactly as it does now.

**Validity.** `expiresAt > issuedAt` and `expiresAt - issuedAt <= maximumRaisedLevelSeconds`. JSON
Schema cannot express arithmetic, so both are enforced in the generated validators of all three
languages — the same place the manifest's expiry rules already live. A document failing either check
is rejected and the endpoint uses the default.

### 3.3 Limits

New file `schema/agent-diagnostics-limits.v1.json`:

```json
{
  "formatVersion": 1,
  "protocolVersion": 1,
  "outerIngressBytes": 4096,
  "nestingDepth": 4,
  "aggregateJsonNodes": 64,
  "maximumSafeInteger": 9007199254740991,
  "maximumRaisedLevelSeconds": 86400,
  "configurationPollIntervalFloorSeconds": 300
}
```

`maximumRaisedLevelSeconds` is 24 hours: long enough to catch a once-a-day symptom, short enough that
a Mac someone forgot about is back to `info` by tomorrow. `configurationPollIntervalFloorSeconds`
matches `assignmentPollIntervalFloorSeconds` because the fetch rides the same poll; it is stated
separately so decoupling them later is a limits change and not a code change.

### 3.4 Generated surface

TypeScript — new `typescript/src/agent-diagnostics-generated.ts`:

```ts
export const agentDiagnosticsLimitsV1 = deepFreeze({ /* the limits file, verbatim */ } as const);
export type AgentDiagnosticsLevelV1 = "error" | "info" | "debug";
export const agentDiagnosticsDefaultLevelV1 = "info";
export interface AgentDiagnosticsLevelsV1 {
  readonly daemon: AgentDiagnosticsLevelV1;
  readonly containment: AgentDiagnosticsLevelV1;
  readonly rootHelper: AgentDiagnosticsLevelV1;
}
export interface AgentDiagnosticsConfigurationV1 {
  readonly schemaId: "urn:brewmdm:protocol:agent-diagnostics-configuration:v1";
  readonly protocolVersion: 1;
  readonly levels: AgentDiagnosticsLevelsV1;
  readonly issuedAt: number;
  readonly expiresAt: number;
}
```

Swift — new `swift/Sources/BrewMDMProtocol/Generated/AgentDiagnosticsV1.swift`:

```swift
public enum AgentDiagnosticsLimitsV1 {
  public static let outerIngressBytes = 4_096
  public static let nestingDepth = 4
  public static let aggregateJsonNodes = 64
  public static let maximumSafeInteger = 9_007_199_254_740_991
  public static let maximumRaisedLevelSeconds = 86_400
  public static let configurationPollIntervalFloorSeconds = 300
}
public enum AgentDiagnosticsLevelV1: String, Codable, Equatable, Sendable {
  case error; case info; case debug
  public static let `default` = AgentDiagnosticsLevelV1.info
}
public struct AgentDiagnosticsLevelsV1: Codable, Equatable, Sendable {
  public var daemon: AgentDiagnosticsLevelV1
  public var containment: AgentDiagnosticsLevelV1
  public var rootHelper: AgentDiagnosticsLevelV1
}
public struct AgentDiagnosticsConfigurationV1: Codable, Equatable, Sendable {
  public var schemaId: String
  public var protocolVersion: UInt64
  public var levels: AgentDiagnosticsLevelsV1
  public var issuedAt: UInt64
  public var expiresAt: UInt64
}
```

Go — new package `go/agentdiagnostics/generated.go`:

```go
package agentdiagnostics

const (
    AgentDiagnosticsV1OuterIngressBytes uint64 = 4096
    // … one per limits key, named by the existing goName() convention
)
const DefaultLevelV1 LevelV1 = "info"

type LevelV1 string
const ( LevelV1Error LevelV1 = "error"; LevelV1Info LevelV1 = "info"; LevelV1Debug LevelV1 = "debug" )
type LevelsV1 struct {
    Daemon      LevelV1 `json:"daemon"`
    Containment LevelV1 `json:"containment"`
    RootHelper  LevelV1 `json:"rootHelper"`
}
type ConfigurationV1 struct {
    SchemaID        string    `json:"schemaId"`
    ProtocolVersion uint8     `json:"protocolVersion"`
    Levels          LevelsV1  `json:"levels"`
    IssuedAt        uint64    `json:"issuedAt"`
    ExpiresAt       uint64    `json:"expiresAt"`
}
```

Hand-written codecs: `agentdiagnostics.EncodeConfigurationV1` / `DecodeConfigurationV1` in Go (the
control plane produces it and must not emit something it cannot read back),
`AgentDiagnosticsProtocolV1.decodeConfiguration` in Swift, `decodeAgentDiagnosticsConfigurationV1` in
TypeScript. All three enforce the §3.2 validity rules.

Generator plumbing follows the established pattern exactly: a `sourcePaths` entry, an
`agentDiagnosticsOutputs` map, a `renderAgentDiagnosticsBindings()` in a new
`typescript/scripts/generate-agent-diagnostics.mts`, plus a `--check` block and a write block in
`generate.mts`.

### 3.5 Who consumes it, and how

#### control-plane

**New route**, device-session authenticated, always 200 — never 404:

```
GET /agent/v1/diagnostics/configuration   →  200 application/json
```

Always returning a document, even an all-`info` one, removes the "404 means default" ambiguity that
would otherwise put defaulting logic on both ends.

**Schema.** A fleet-default row and per-device overrides:

```sql
CREATE TABLE device_diagnostics_levels (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    daemon_level text NOT NULL CHECK (daemon_level IN ('error','info','debug')),
    containment_level text NOT NULL CHECK (containment_level IN ('error','info','debug')),
    root_helper_level text NOT NULL CHECK (root_helper_level IN ('error','info','debug')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    set_by_user_id uuid NOT NULL REFERENCES users (id),
    CHECK (expires_at > issued_at)
);
```

plus a single-row fleet-default table of the same shape without `device_id`. Resolution: a live
per-device row wins; otherwise the fleet default if live; otherwise all-`info` with
`expiresAt = issuedAt + maximumRaisedLevelSeconds`. The server refuses to write an `expires_at`
further out than `maximumRaisedLevelSeconds` from now.

Owner API to set and clear it, audited like every other owner mutation.

#### macos-agent

The daemon's endpoint-update task fetches the configuration once per cycle, **before** `runOnce()`,
through the same `BrewMDMDaemonEndpointUpdateTransport`. A fetch or decode failure is logged with the
existing closed vocabulary and applies the default; **it never aborts the poll**, because a
diagnostics failure must not stop updates.

Applying it: `BrewMDMSystemEndpointLogger` gains a level floor it consults per record, and the daemon
configures the `uk.brewmdm` subsystem's persistence to match. `BrewMDMEndpointLogRecord.level` and
`BrewMDMEndpointLogEvent.level` are unchanged.

---

## 4. `macos-agent#22` — do asks 4, 5 and 6 need a protocol change?

Checked against source, not against the issue body. The body's claim that *nothing in this
specification requires a protocol change to ship* is **broadly right and imprecisely stated**: one ask
needs nothing, one needs a limits entry, and one needs a real protocol change that this batch
deliberately does not make.

### Ask 4 — compliance reason: **NO protocol change needed**

`BrewMDMDaemonComplianceState` lives in `Sources/BrewMDMXPC/DaemonStatusXPC.swift` — a local XPC DTO,
not a protocol document. The only writer is
`HomebrewRemoteOperationComposition.submitContainmentReport`, at `Sources/BrewMDMDaemon/HomebrewRemoteOperationComposition.swift:428`,
and the value comes from `receipt.compliance` — the containment-report receipt.

Three facts settle it:

1. **The reason vocabulary already exists in protocol.** The verdict is computed server-side in
   `internal/compliance/service.go` from `containmentViolation(report.Outcome)`, and `outcome` is the
   10-value closed enum in `schema/homebrew-containment-report.v1.schema.json`. That *is* the reason.
2. **The control plane already stores it.** `device_homebrew_compliance_state.latest_outcome`.
3. **The receipt is not a protocol document.** It is hand-produced in
   `internal/httpapi/agent_wave2_routes.go:236`, described in the OpenAPI at
   `internal/httpapi/router.go:1322`, and hand-validated in the agent at
   `Sources/BrewMDMMacOSProcess/HomebrewContainmentReportLatch.swift`. Widening it from
   `{executionId, acceptedAt, complianceStatus}` to add `complianceOutcome` is a control-plane HTTP
   contract change in two repositories and touches `m7kni/brewmdm-protocol` not at all.

**Trap, and the reason ask 4 cannot be done daemon-locally.** The daemon holds `report.outcome` for
the report it just submitted, so it looks like the reason is already in hand. It is not:
`complianceStatus` is sticky — `internal/compliance/service.go` sets `non-compliant` when
`priorStatus == "non-compliant"` **or** the current outcome violates. A device can be non-compliant
because of an execution hours ago, and the local report's outcome would then be a confident wrong
answer. `decisions.md` says the app must never invent a cause; inferring it from the wrong execution
is inventing it. **The reason must be supplied on the receipt.**

### Ask 5 — administrator contact in policy: **YES, and deliberately out of this batch**

Nothing named `administratorContact` or equivalent exists anywhere in the three repositories —
verified by search, not assumed. So it is a genuinely new wire field.

It must go in the **signed** `effective-policy.v2` payload, not in the unsigned configuration document
§3 introduces, even though that document exists now and would be free. An "Email to IT" address the
app presents to a user is a social-engineering surface: an attacker who can substitute it gets a
phishing channel with the management agent's authority behind it. The entire point of signed policy
is that the transport is not the authority, and this is precisely a value where that matters.

That makes it a change to the canonical signed payload, `effectivePolicySignedFrames`, and the policy
signing path — the highest-blast-radius surface in the system. **Batching it here would put the update
-visibility work behind a policy-signing migration**, which is the opposite of why these three were
batched. It gets its own cut, with the policy trust model reviewed as a whole.

### Ask 6 — installed version strings: **YES, but limits-only — and the number is not knowable yet**

The data is already daemon-local: `HomebrewInventoryCollector` produces the snapshot the daemon sends
to the server, so projecting installed versions onto `BrewMDMDaemonStatusSnapshot` needs no new wire
document and no server round trip. The XPC seam is not protocol.

What it does need is a **numeric bound** — the projected list length, and the version-string byte cap
— and #22's own standing constraint puts every list length in
`schema/companion-app-runtime-limits.v1.json`, which is a protocol file. So: a protocol change, but a
two-key limits addition and nothing else.

**It is not in this cut, on purpose.** The correct bound depends on the projection's shape — every
installed package, or only those the effective policy names — and that is not frozen anywhere.
`protocol-limits.v1.json` bounds inventory at `packageRecords: 20000`, and
`effective-policy-limits.v1.json` bounds a policy section at 4096; picking a number between them with
no source is exactly the "a generic template is not a product spec" failure that already cost #22 a
rewrite. The bound lands with the projection design, in the same change, from the same source.

---

## 5. Deliberately not in this cut

Each of these looks like an obvious addition. Each is absent for a stated reason, so nobody
"fixes" it later without reading the reason first.

**5.1 Any free-text field, anywhere.** No `message`, no `detail`, no `path`. Every new field is a
UUID, a member of a frozen enum, or an integer. This is what keeps §3.2's unsigned-transport argument
sound.

**5.2 Widening the diagnostics document beyond log levels.** It is not a general agent-configuration
channel. The moment it carries something with authority — an administrator contact, a poll interval,
a feature switch — the "it grants no authority, so it need not be signed" argument collapses, and it
would have to be signed policy. Anything with authority goes in `effective-policy.v2`.

**5.3 Log streaming to the control plane.** `macos-agent#43`, waiting on its own ideation pass by
Rob's decision, 2026-08-10. §2.3's refusal report is one overwritable state per assignment with
server-owned counting — structurally not a record stream, and it must not grow into one.

**5.4 Making the apply job's *thrown* failures visible.** `EndpointUpdateApplyComposition.runOnce()`
writes a failure drop at exactly two sites (§2.2). Its `rejected` / `expired` / `persistence` /
`notForward` paths **throw** instead, producing no terminal outcome at all, so an assignment can sit
at `staged` indefinitely and invisibly. That is Case 2 of `#57` one layer later, it is real, and it is
**not fixed here** — it is a consumer change with no schema in it. Filed as `macos-agent#50`. The
vocabulary this batch freezes is already sufficient to carry it when it lands.

> **Correction, 2026-08-10, after this document was frozen.** The paragraph above originally gave a
> second reason: *"the apply job is a separate root-privileged launchd job with no session, so
> reporting from it needs a new path from the apply job to the daemon, which is a privilege-boundary
> design, not a schema addition."* **That was WRONG, and it was wrong in the direction that parks
> work.** The path already exists and is already used *by the two sites named in the same sentence* —
> `failureStore.write(EndpointUpdateApplyFailureDrop(...))` at
> `Sources/BrewMDMEndpointApply/EndpointUpdateApplyComposition.swift:158` and `:179`. The root job
> writes a file, the daemon drains it. Every throwing site sits after `guard let staged = try
> reader.read()`, so the manifest identifier and the store are both in scope at all of them. No new
> mach service, no new helper, no new authority, no design fork. The error came from reading the
> two-writer doc comment on `EndpointUpdateApplyFailureDrop`, which describes the current sites
> accurately and reads as though it describes the mechanism's limits. `macos-agent#50` carries the
> per-site table and the one genuine gap: the drop hardcodes `stage: apply`, which is wrong for the
> assessor refusal, and widening it is a local file format change that consumes members this batch
> already froze.

**5.5 Endpoint-supplied timestamps and counters on the refusal report.** The server owns
`first_refused_at`, `last_refused_at` and `refusal_count`. Endpoint clocks are untrusted, and an
endpoint-owned counter would need durable state the endpoint does not otherwise need. The wire
document is three fields and the endpoint holds nothing.

**5.6 `session` and `resolve` stages, `session-unavailable` and `cancelled` causes.** §2.2 — a
refusal the endpoint cannot report is not a wire value, and `cancelled` is shutdown, not a refusal.

**5.7 `warn`.** §3.0 — no record can be emitted at it.

**5.8 Per-group precedence on the wire.** §3.1 — the endpoint receives the resolved answer.

**5.9 Any new numeric bound on the endpoint-update delivery documents.** §2.3 — the shapes are fixed
and there is nothing to bound.

**5.10 Device identifiers as metric labels.** Standing constraint. Per-device attribution lives on
the assignment row and on traces; anything fleet-sized aggregates by cause and ring.

---

## 6. Order of work

1. **This document.** Frozen before any consumer code exists.
2. **`m7kni/brewmdm-protocol`, one cut**: schemas, limits, generator, regenerated Go/Swift/TypeScript,
   hand-written codecs, conformance tests, `docs/`. Then `pnpm package:prepare` and
   `pnpm release:prepare` — **the release archive covers `docs/` and `schema/`, so a change here that
   skips those goes red on the stale `release/v1.0.0/SHA256SUMS` check, and only `pnpm check:node`
   catches it.**
3. **Both consumer pins**, in the same wave. `control-plane` `go.mod`/`go.sum`. `macos-agent`
   `Package.swift`, `Package.resolved`, `ci.yml` (three refs), `release-package.yml` (one),
   `Scripts/check-{ci,package,release-workflow}-policy.sh`, the three matching `.test.sh` mutation
   fixtures, and `docs/architecture.md`. Exact-SHA CI green in all three.
4. **Consumer implementation**, lane by lane, against §2.5 and §3.5.

---

## 7. Addendum, 2026-08-10 — the two seams wave 11 parked on

Wave 11 landed `control-plane#57` end to end and **correctly parked both halves of
`macos-agent#42`**, in each case because this document was underspecified rather than wrong. Both
parks were verified against source on the main thread before being accepted. This section is the
missing freeze. It has the same standing as §2 and §3: settled, and a lane may code against it
without asking.

### 7.1 The owner diagnostics API — CP-3's blocker

§3.5 said "Owner API to set and clear it, audited like every other owner mutation" and stopped. That
is not a contract: it named no route, no method, no payload, and — the question that actually blocks
an implementation — **no target semantics.** "Clear" could mean the per-device override, the fleet
default, or both, and choosing between those is a public authorization decision an implementation
lane must not invent. Wave 11 was right to stop.

**Frozen: the URL names the target, always. No request body ever selects which layer it acts on.**

```
GET    /api/v1/diagnostics-levels                     -> 200  the fleet default (or the all-info default)
PUT    /api/v1/diagnostics-levels                     -> 204  set the fleet default
DELETE /api/v1/diagnostics-levels                     -> 204  clear the fleet default ONLY
GET    /api/v1/devices/{deviceId}/diagnostics-levels  -> 200  the RESOLVED configuration for that device
PUT    /api/v1/devices/{deviceId}/diagnostics-levels  -> 204  set that device's override
DELETE /api/v1/devices/{deviceId}/diagnostics-levels  -> 204  clear that device's override ONLY
```

The device-scoped shape mirrors `PUT /api/v1/devices/{deviceId}/update-ring`, which is the existing
per-device owner mutation in `internal/httpapi/owner_endpoint_update_routes.go:55` — same
`validMutation` gate, same `browser.authorizeRequest`, same `writeFailure` vocabulary, same
`Cache-Control: no-store` and `204` on success.

**A `DELETE` never cascades.** Clearing the fleet default leaves per-device overrides standing;
clearing a device's override leaves the fleet default standing. There is deliberately no
"clear everything" route: a single call that silently quiets an entire fleet's diagnostics is the
shape of an accident, and two calls is not a hardship.

**PUT request body**, for both scopes:

```jsonc
{
  "levels": { "daemon": "debug", "containment": "info", "rootHelper": "error" },
  "expiresInSeconds": 3600
}
```

**`expiresInSeconds` is relative, not absolute, and that is the point.** The server stamps `issuedAt`
from its own clock and computes `expiresAt = issuedAt + expiresInSeconds`, so no browser clock is ever
trusted and there is no skew to reason about. It must be `>= 1` and
`<= maximumRaisedLevelSeconds` (86400); anything outside that is `ErrInvalidInput`, not a clamp — a
silently clamped expiry is a lie about how long the fleet is loud for.

**`GET /devices/{deviceId}/diagnostics-levels` returns the resolved answer *and its provenance*:**

```jsonc
{
  "levels": { "daemon": "debug", "containment": "info", "rootHelper": "info" },
  "issuedAt": 1786382400,
  "expiresAt": 1786386000,
  "source": "device"          // "device" | "fleet" | "default"
}
```

`source` exists because "why is this Mac at debug?" is the first question an admin asks, and without it
the answer requires two more calls. It is a closed three-value vocabulary and it is **owner-facing
only** — it never appears on the agent document, which stays exactly as §3.2 froze it.

**Authorization: `authz.EndpointUpdateManage`**, the same capability as `AssignRing`. Raising a log
level is strictly less powerful than moving a device between rollout rings, so it needs no new
capability and must not get one. Reads use `authz.EndpointUpdateRead`. Both mutations are audited like
every other owner mutation.

### 7.2 How the endpoint applies a level — MA-1's blocker

§3.2 said "Applying `debug` also means configuring the `uk.brewmdm` subsystem so `debug` is persisted".
**That was wrong, and wave 11 was right to refuse to fake it.** Three facts, all re-verified on the
main thread rather than taken from the report:

- `Launchd/uk.brewmdm.daemon.plist` sets `UserName brewmdm`. **The daemon is not root.**
- `man log` line 133: subsystem/category configuration **"Requires root access."**
- `log help config` lists the valid `level` and `persist` values as **`off | default | info | debug`**.
  There is no `error`, so an `error` floor has no direct `log config` expression at all.

An implementation that called `log config` from the daemon would have failed silently and persisted
nothing — a green unit test over a dead feature, which is exactly the false pass this project keeps
writing down.

**Frozen: the configured level selects the `os_log` type the record is emitted at. There is no
`log config` call, no root, and no new privilege path.**

```
effective = levels[record.component]

error :  emit only error-severity events, via logger.error()
info  :  + info-severity events, via logger.info()              <- today's behaviour, unchanged
debug :  + debug-severity events, ALSO via logger.info()
```

Records below the floor are **not emitted at all**, which is where the saving comes from at `error`.
Records at or above it are emitted at an `os_log` type macOS persists **by default**:
`macos-agent#49` live-verified exactly this on these VMs — `INFO PERSIST_DEFAULT`, 80 records over 24
hours, readable after the fact with no configuration and no privilege.

**What this costs, stated plainly:** a `debug`-severity record appears in the unified log at `info`
type. `log show --debug` is therefore never required to read BrewMDM records, which is a side benefit
given the `zsh` builtin trap in `docs/endpoint-diagnostics.md`, but it does mean the `os_log` type is
a *transport* choice and not the record's semantic severity. `BrewMDMEndpointLogEvent.level` remains
the single source of that severity, and it still decides whether a record is emitted at all. **The
configuration selects emission, never content** — §3.2's "more records, never richer ones" is
unchanged and remains the binding constraint.

**Two mechanisms considered and rejected**, so neither gets re-proposed:

- **`log config` via the root apply job.** `uk.brewmdm.apply` is root, runs on a 300-second timer, and
  already reads a drop file the daemon can write — so the channel exists. Rejected because it adds
  *command execution* to a root job whose entire remit is installing a verified package, and "no new
  privilege path" is a standing constraint that has held since the beginning. The gain is literal
  `persist:debug` for `OS_LOG_TYPE_DEBUG`, which is a mechanism, not an outcome; the outcome is
  already had for free.
- **Configuring the subsystem once at install time.** Root is available there, but it would leave
  `debug` persisted permanently, which is the disk-and-privacy problem `macos-agent#42` names in its
  own body.

### 7.3 `macos-agent#50` — the drop format, since it consumes members this batch froze

Recorded here because #50's one real design question is about a file format that carries this
document's vocabulary, and answering it in two places would be the second-vocabulary failure §1 exists
to prevent.

`EndpointUpdateApplyFailureDrop` currently hardcodes `stage: apply` on the way to disk (see the
correction under §5.4 for why the *privilege* half of that section was wrong). **That hardcoding is
correct for the two sites that write the drop today and wrong for the throwing sites #50 adds** — an
assessor refusal at apply time is `assessment`, a staged-read persistence failure is `staged-read`.

**Frozen: the drop carries the stage, it is not inferred.** `EndpointUpdateApplyFailureDrop` gains
`stage: EndpointUpdateFailureStageV1` alongside its existing `cause`, and the store keeps validating
the encoded bytes as a refusal request so a root-written file still cannot hold a pair the wire would
refuse. The two existing sites pass `.apply` explicitly and their behaviour is unchanged.

This is a local file-format change in `macos-agent`, **not a protocol change** — every value it
carries is already frozen in §2.2, and no schema moves.

### 7.4 What §7 does not change

Nothing in §2, §3.1–§3.4, §4 or §5 moves. In particular §5.2 still stands: the agent diagnostics
document carries log levels and nothing else, and anything that grants authority belongs in signed
policy. §7.1's `source` field is on the **owner** response only and is not part of the agent document.
