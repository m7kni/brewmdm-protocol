# Access-control limits v1 batch

## Scope and revision consequences

This additive batch publishes `schema/access-control-limits.v1.json`, the numeric bounds the control
plane's custom roles and sensitive-value access auditing design names as protocol limits (control
plane `docs/design/custom-rbac-and-sensitive-access-audit.md`, sections 3.4, 3.6 and 4.5, slice SP).
It introduces no wire record, changes no existing record, limit or hash revision, and authorises no
role, capability or reveal. The immutable repository revision and release archive do change.

The batch generates `accessControlLimitsV1`, `AccessControlLimitsV1` and Go package `accesscontrol`
constants. Each language exposes two hand-written helpers: a strict validator for the three ceiling
bounds and a threshold predicate for the burst alarm. They check numbers a caller has already
measured; they do not normalise a name, count roles, read the audit trail or raise an alarm.

## Values

All values are BrewMDM design policy. No external standard sets them.

| Key | Value | Rationale and rejected alternative |
| --- | ---: | --- |
| `formatVersion` | 1 | First access-control limits format; metadata, not a selectable bound. |
| `customRoleNameMaximumCodePoints` | 64 | Inclusive maximum, measured in Unicode scalar values of the name **after** NFKC normalisation, the form the control plane stores and compares. Sixty-four fits a descriptive help-desk or security-read label in any one script while keeping pickers, display and the confusable skeleton bounded. Zero is refused: a role needs a name. Rejected: a byte bound, which would penalise non-Latin scripts the design permits. |
| `liveCustomRolesMaximum` | 64 | Inclusive maximum number of live (not retired) custom roles in one instance, measured as the count **including** the role being created. Sixty-four is far beyond the handful of role shapes the design targets while bounding the role picker, the per-request capability resolution and the retire-blocked projection. Retired roles do not count, so retirement frees a slot. Zero is a valid count. Rejected: unbounded roles, which make every picker and resolver path unbounded. |
| `sensitiveRevealBurstThreshold` | 5 | The number of reveals by one actor within the window that raises the burst alarm. Reaching the threshold raises it; it is not a ceiling and refuses nothing. Reveals are per incident and each needs its own passkey assertion, so five in an hour is outside a single lockout or recovery. Rejected: 3, which pages the owner during an ordinary multi-device incident; 10, which lets a compromised session read many values before anyone hears. |
| `sensitiveRevealBurstWindowSeconds` | 3600 | Inclusive maximum age, in seconds, of a reveal that still counts toward the threshold: a reveal at elapsed time `0 <= t <= 3600` before the current one is in the window. One hour matches the design's "one alarm per window" so a sustained burst pages at most hourly. Rejected: a sliding day, which keeps a quiet actor near the threshold for a whole shift. |

## Enforcement contract

`ValidateBoundV1` / `validateAccessControlBoundV1` accept only `customRoleNameMaximumCodePoints`,
`liveCustomRolesMaximum` and `sensitiveRevealBurstWindowSeconds`, each an inclusive maximum.
`customRoleNameMaximumCodePoints` refuses zero; the other two accept it (no live roles; a reveal in
the same second). Negative, fractional, nonfinite and unsafe values, unknown keys,
`formatVersion` and `sensitiveRevealBurstThreshold` are refused.

`SensitiveRevealBurstReachedV1` / `sensitiveRevealBurstReachedV1` take the count of reveals by one
actor within the window, including the current one, and return true when it is at least the
threshold. A negative or noninteger count is refused.

`vectors/access-control-limits-boundaries.v1.json` holds the shared boundary cases, expressed
relative to the limits source (at, below and above each ceiling, zero, negative, refused keys, and
the burst outcomes around the threshold). Go, Swift and TypeScript tests compare every generated
value with the limits source and run every vector case against their own helpers.

## What counts, and what is deliberately out

- Which audit events count as a reveal toward the threshold is the control plane's decision in its
  burst-alarm slice (S8b) under the design's section 4.5; this file fixes only the numbers.
- Pre-normalisation ingress size of a role name is bounded by the control plane's request body
  limits, not here.
- No reserved-name list, character class or confusable table lives here: those are not numeric
  bounds and stay in the control plane.

## Consumers

- Control-plane: repinned in the same loop (`go.mod`, both `go.sum` lines and every full-SHA pin in
  `.github/workflows/ci.yml`). The repin proves compilation only; the role-administration (S4, S5)
  and burst-alarm (S8b) slices are the first readers.
- Agent-core, macos-agent, linux-agent: additive constants and helpers only, with no reader and no
  changed record. Not repinned for this batch.
- TypeScript package: additive exports and the reproducible package archive are included.
