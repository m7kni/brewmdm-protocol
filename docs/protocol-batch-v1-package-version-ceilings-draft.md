# Protocol batch draft — package version ceilings and effective-policy v4

## Status, grant and immutable boundary

BMC-0097 (per-package version ceilings): **root-frozen batch, not an approved whole cut**.
Root grant `rootD188-24` freezes the independently reviewed candidate SHA-256
`d5973f9b2dd6724e1e59540773c79646b347679807b1cad06c51149aa826e7fe`.
Independent guarded design PASS is recorded in
/Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop188/VERSION-BATCH-REVIEW/return.md.
BMP-0028 (version ceiling schemas limits and fixture foundation) implements only the separately
granted contract/generation foundation. This attribution replaces only the draft status; the reviewed
normative text below is preserved. No whole-feature acceptance, consumer/pin change, capability
advertisement, activation or release authority is implied.

The computational authority is the independently reviewed selected R+A candidate at
/Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop187/VERSION-ORDER/contract-draft.md,
SHA-256 `36946239e411e52b5cc7f347eea9c9fbb1e8e9f1c89433bb83a79f8ebb43a711`.
Its PASS is recorded in
/Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop188/VERSION-REVIEW/return.md.
Historical selection evidence remains root-attested; this batch neither reopens R+A nor claims an
independent historical rehash.

## Proposed exact wire cut

Add `schema/effective-policy.v4.schema.json`, schema ID
`urn:brewmdm:protocol:effective-policy:v4`, envelope `protocolVersion: 4`, and payload
`schemaRevision: brewmdm.effective-policy/v4`. V4 inherits the v3 envelope, presence/admission terms,
optional upgrade safety, and optional advisory version-lock assignment, with one new optional
payload member `versionCeilings`. Do not add that member to v2 or v3. Existing schema IDs, accepted
bytes, canonicalization, framing and exported APIs remain unchanged.

`versionCeilings`, if present, is a nonempty array of closed entries. Each entry contains exactly:

| Member | Contract |
| --- | --- |
| `package` | Closed existing package reference: exactly `kind` (`formula` or `cask`) and `identity` (canonical tap/token identity under the existing effective-policy grammar and byte bound). |
| `maximumVersion` | Nonempty exact version spelling, accepted by package-version-order v1 for this entry's kind and generated comparison bound. No trimming or normalization in signed data. |

The array sorts by the tuple `(package.kind UTF-8 bytes, package.identity UTF-8 bytes)`; compare
coordinates separately, not a locale comparator, concatenated delimiter key or version comparator.
There is at most one entry per exact kind/identity, even when maxima differ. Refuse unsorted or
duplicate input; a producer sorts validated entries before signing, but a decoder never repairs it.
Absent means no ceilings; explicit empty arrays, null, missing entry members, unknown members at
any nesting level, unresolved/alias identity and unsupported maximum text refuse. Removing the
last ceiling produces omission in a newly signed v4 artifact. No new package-identity format,
alias equivalence, ceiling-specific signature or per-entry effective revision is introduced.

V4 canonical payloads retain exact maximum text and semantic array order, use inherited canonical
object-key/escape rules and include the new member in canonical key order. Digest and byte length
are recomputed. Signature frames retain the existing `brewmdm.effective-policy` domain, frame
count/order, authority/key epochs and framing widths; the protocol-version frame is the single
byte `04`, not `03`. This binds a v4 digest to the v4 envelope without inventing a signing key,
bootstrap, transition, or signature purpose. Existing policy trust-bootstrap/transition v2 contracts
are unchanged. A v4 bundle advances the existing effective-revision namespace; equal coordinates
are idempotent only for identical authenticated envelope and payload bytes. Do not strip the new
member and verify, persist or apply a synthesized v2/v3 policy.

Ceilings are restrictive admission constraints, not required-version locks or mutation commands.
An entry may constrain an optional package or dependency without making it required. Existing
admission/prohibition/privilege checks still win; no ceiling authorizes installation, removal,
reinstallation, downgrade, containment bypass or deletion. Ordinary eligibility returns after a
ceiling is removed, subject to every other selected-policy and upgrade-safety check. Advisory
`versionLockAssignment` retains its independent advisory meaning and capability; it is not ceiling
enforcement evidence.

## Fail-closed revision and authenticated capability disposition

Propose the exact new reader capability **`version-ceilings-enforcement/v1`**. A v4 reader requires
this capability for the complete v4 contract, even if `versionCeilings` is absent. Presence of a
version-lock assignment additionally requires its existing visibility capability; neither that
capability nor `upgrade-safety-reader/v1` implies ceiling support. A new API/type, compiled SHA,
agent build/version, installation record, tolerant decoder, or successful repin is not support.

The old schema rejects the new member; the current Go/Swift strict v3 entry points also close
payload keys. This does not prove every deployed reader uses those entry points: ordinary Swift
Codable decoding can ignore unknown keys. Revision discrimination is therefore mandatory, not a
comment promising an old reader will honor a new v3 field. Old v2/v3 readers must refuse the v4
schema ID, envelope version and payload revision; tests must exercise the product's real ingress,
not only schema validation. Current v3 is **not** ceiling capable.

### Smallest explicit authentication cut: candidate-only new identity

Add **`schema/reader-capability-candidate.v2.schema.json`**, with schema ID
**`urn:brewmdm:protocol:reader-capability-candidate:v2`**. This is the successor of the existing
`ReaderCapabilityCandidateV1` contract, not device-authentication proof v3. The new candidate is a
closed object with exactly these required members and one optional member:

| Member | New candidate v2 contract |
| --- | --- |
| `schemaId` (required) | Exact `urn:brewmdm:protocol:reader-capability-candidate:v2`; this required on-wire discriminator is included in the original request digest. No separate numeric version member is needed. |
| `deviceId` (required) | Existing lowercase canonical device UUID grammar. |
| `keyId` (required) | Existing lowercase canonical key UUID grammar. |
| `readerCapabilities` (optional) | Nonempty strictly UTF-8-byte-sorted, duplicate-free array from the closed vocabulary `upgrade-safety-reader/v1`, `version-ceilings-enforcement/v1`. Absence means empty; explicit empty/null/non-string/unknown values refuse. |

The new candidate references the existing authentication-v2 UUID and resource-bound authorities;
it does not copy numeric literals or alter them. It introduces no new operation or privilege.
The existing `schema/device-authentication.v2.schema.json`, including
`#/$defs/readerCapability` and `#/$defs/readerCapabilityCandidate`, stays byte-for-byte unchanged.
Keep all existing candidate-v1 codec/set-validation/digest APIs and their accepted sets unchanged;
introduce separately named new candidate-aware surfaces instead of broadening old APIs. The prior
capacity/future-growth wording permits the same array *shape* in a future identity, not widening
accepted values under the old ID. There is no compatibility exception to approve.

At the existing challenge-issuance endpoint, dispatch only after strict bounded raw-JSON preflight:
**absent `schemaId` -> the unchanged legacy candidate-v1 decoder; present exact new `schemaId` ->
the separate new candidate-v2 decoder; any other present value -> refuse without fallback**.
Duplicate/escaped-duplicate keys, wrong types, malformed bytes and invalid selected schemas refuse
before challenge creation. Do not dispatch from a capability token, add `schemaId` on the server,
try multiple tolerant decoders until one accepts, or strip an unrecognized member. A legacy body
with the new capability still fails the unchanged legacy decoder. A tagged new body fails that
legacy decoder's exact-key check even if it lists only an old capability. This defines an explicit
union at the HTTP endpoint, not a widened old schema or a new HTTP negotiation header.

### Exact route, proof, challenge and digest dispositions

| Surface | Disposition |
| --- | --- |
| Candidate request | Existing `POST /agent/v1/authentication/challenges`, `Content-Type: application/json`, now explicitly selects legacy candidate v1 or the tagged candidate v2 above. No new route, query negotiation, header carrier or authentication proof tuple. |
| Challenge response | Existing device-authentication v2 `proof-challenge`, `protocolVersion: 2`, unchanged exact fields. `proofKind: device-session`, `method: POST`, `registeredRoute: /agent/v1/authentication/session`. The plural challenges route is issuance transport, **not** the signed route. The challenge is not newly server-signed. |
| Device proof | Existing domain `brewmdm.device-authentication`, single protocol byte `02`, existing framed fields/count/order, low-S P-256/P1363 signature and key custody. The existing tuple `(device-session, POST, /agent/v1/authentication/session)` is unchanged. |
| Proof submission | Existing `POST /agent/v1/authentication/session`, existing v2 `proof-submission` with `protocolVersion: 2`. No candidate/schema/capability member is repeated or added to it. Existing idempotency header/receipt handling remains. |
| Session/receipts | Existing v2 session token, wire records, credential/receipt wrappers and lifetimes unchanged. New capability comes only from the proven pending challenge, not any new session-response field, unsigned caller claim or device row. |
| Enrollment | Existing `(enrollment-key-possession, POST, /agent/v1/enrollment/complete)` ceremony and all enrollment records remain unchanged. Candidate v2 is only for device-session challenge issuance. |

The issuer strictly validates the selected candidate before issuing a challenge. Compute SHA-256 over
**the exact received UTF-8 candidate bytes**, including `schemaId` and the full capability array,
with the existing base64url digest representation. Persist that digest and the validated capability
set on the same pending challenge bound to the device/key, random challenge, challenge ID and existing
issue/expiry coordinates. The server must not rebuild JSON or hash a projection, reserialization,
normalized array or proof-submission body. Persisted decoded set/digest must originate from the same
successful decode; representation/storage changes, if needed, belong to a separately granted owner.

The client retains the bytes it sent, requires the returned `bodyDigest` to equal their exact hash,
and validates the ordinary challenge's instance/device/key, proof kind, method, registered route,
challenge identifiers and freshness before signing. It signs that unchanged v2 challenge envelope,
including the digest. Submitting a digest for a stripped, different-schema, reordered or otherwise
changed candidate cannot prove the original request. Server verification uses the locked pending
challenge's digest/coordinates, not a newly submitted capability claim. Only after successful proof
may it copy that challenge's capability set immutably to the issued session. No global capability
update or upgrading an already-issued incapable session is permitted.

Exact proof/idempotency replay returns the original receipt and original session capability state;
a different proof with a reused key conflicts, and a consumed challenge cannot mint a second session.
A changed candidate needs a fresh challenge. Candidate-schema identity is already cryptographically
bound by its required field inside `bodyDigest`; no new signed frame or challenge echo is needed.
The capability-set cache digest retains the existing length-framed domain
`brewmdm.reader-capabilities/v1` and sorted-string encoding; a separately named new candidate-aware
validator applies the new closed set. Existing digest APIs keep rejecting the new string. Identical
legacy sets retain identical digests; new sets are computed from their full validated contents.
A set digest is a cache coordinate, not schema selection or authorization.

### Why candidate-only is sufficient; why full authentication v3 is unnecessary

Source evidence in the inspected protocol base:

- `schema/device-authentication.v2.schema.json` has top-level `oneOf` branches only for
  `proofChallenge`, `proofSubmission` and `deviceSession`; the candidate is a separate `$defs`
  contract, not one of those messages. It currently has no on-wire schema/version discriminator.
- `go/deviceauthv2/reader_capabilities.go`,
  `swift/Sources/BrewMDMProtocol/ReaderCapabilities.swift` and
  `typescript/src/reader-capabilities.ts` expose independent candidate-v1 entry points with exact
  keys and the old closed vocabulary. The new required discriminator therefore creates disjoint
  candidate languages without changing their accepted sets.
- `go/deviceauthv2/device_authentication.go` `BuildSignedBytes`/`validEnvelope`, Swift
  `DeviceAuthenticationProtocolV2.buildSignedBytes`, and TypeScript
  `buildDeviceAuthenticationSignedBytesV2` bind the existing digest bytes as a frame; they do not
  parse the digest's input as a legacy candidate. Existing v2 proof semantics already bind arbitrary
  exact candidate bytes. Their revision, tuple, digest width and frame contract do not change.

Thus a **new candidate schema identity plus explicit endpoint dispatch and exact-byte proof binding
suffices**. Merely allocating a file/ID without the required on-wire discriminator and dispatch
would not suffice. Full device-authentication v3 would unnecessarily change proof/challenge/session
revisions for records whose wire and meaning remain unchanged. It is needed only if a future design
actually changes those records, proof frames/domain/tuple or the meaning of `bodyDigest`; this batch
does none of those. New candidate bytes yield new digest/signature inputs through an unchanged v2
contract; that is not a reassignment of any old schema ID.

Read-only consumer confirmation: existing route declarations in
`/Users/rob/repos/brewmdm/brewmdm-control-plane/internal/httpapi/agent_routes.go` use the two routes
above. Its challenge handler and
`/Users/rob/repos/brewmdm/brewmdm-control-plane/internal/device/authentication.go` both currently call
the legacy candidate decoder; the latter hashes `raw` and persists the decoded set with the digest.
Both actual ingress layers need explicit new dispatch; changing only the route adapter is inadequate.
`/Users/rob/repos/brewmdm/brewmdm-control-plane/internal/device/authentication_session.go` verifies
against the locked challenge and registered session route. These are source observations, not
executed integration proof or permission to edit those consumer files.

### Rollout and downgrade refusal

First land/review the additive new candidate schema/codecs while leaving all old schemas/exports
unchanged; then integrate both server ingress layers and prove pending-challenge/session binding.
Deploy server recognition before enabling client advertisement under a separate release grant.
Old clients continue using legacy bytes unchanged; new servers must still accept exactly that old
contract. Old servers reject the tagged new candidate on its unknown required key (and reject the
new capability in an untagged legacy body). An error, timeout, unsupported-schema response or digest
mismatch is **not** permission to retry with an omitted/older schema ID or stripped capability for
ceiling-sensitive operation. No optimistic new-policy activation or advertised support is inferred.
Only a separately selected genuinely legacy/incapable mode may use the old candidate for existing
ceiling-free behavior; it must not claim v4 eligibility or weaken a selected ceiling-bearing policy.
New candidate v2 without the new capability likewise creates an incapable session.

Retain the source-backed compatibility rules at
/Users/rob/repos/brewmdm/worktrees/loop188-VERSION-DESIGN/docs/compatibility.md
and the old carrier contract at
/Users/rob/repos/brewmdm/worktrees/loop188-VERSION-DESIGN/docs/protocol-batch-2026-09-03-upgrade-safety-reader-capability.md.
Root commissions fresh independent guarded design review before freeze; no endpoint activation is
part of this recommendation.

For a session without authenticated ceiling capability, a selected policy containing ceilings must
not be signed/projected as a weaker v2/v3 subset, nor supply ceiling-sensitive offers/admissions.
Use the existing consumer refusal path, with no new route/status/error vocabulary commissioned by
this batch. Capability is immutable per session, so two sessions for one device can differ. Bundle
reuse must bind the selected effective head, authenticated capability-set digest and selected wire
revision, not retrieve an old weaker bundle or a stale matching-capability revision. A capable
session uses v4 for both nonempty and cleared ceilings. A ceiling-free incapable session may retain
its existing legacy projection; a legacy projection cannot satisfy a ceiling-bearing selection.
Do not convert loss of capability into removal of a configured ceiling.

A server refusal cannot revoke already cached authority on an old endpoint. Before activation,
consumer/release owners must prove all relevant mutation paths enforce the selected restrictive
revision or refuse; otherwise keep ceiling activation unavailable for that scope. Session advertising
is evidence for that session, not a durable fleet-wide capability promise. This design authorizes
no deployed-host claim, release dispatch, or unsafe fallback to last-known-good *weaker* authority.
A newer selected-policy floor, once durably accepted, must survive reboot and reject downgrade.

## Computational helper contract (selected R+A, unchanged)

Logical helper: `ComparePackageVersionsV1(kind,left,right)` returning relation and reason; language
spellings/exports must be reviewed in the helper slice, not invented as a second product interface.
Closed relations are `less`, `equal`, `greater`, `incomparable`. Comparable results have an empty
reason. Closed incomparable reasons are `unknown-kind`, `invalid-text`, `version-too-long`,
`floating-version`, `unsupported-syntax`, `revision-out-of-range`.

Supported entire upstream grammar is ASCII `[0-9]+(?:\.[0-9]+)*`. Formula alone may append exactly
one terminal `_[0-9]+` revision. Remove component leading zeroes locally, ignore trailing zero core
components, and pad missing components with zero. Compare significant digit counts then ASCII
bytes, not floats or bounded integers; compare formula revision only when cores tie. Missing
revision equals zero. Revision leading zeroes are insignificant, including for the range check.
There is no raw-equality shortcut for unsupported text. Preserve original version bytes in authority
and observations.

Unknown kind wins before parsing. Otherwise choose one pair-wide reason, invariant under swapping
operands: invalid text, byte length, floating marker, syntax, formula revision range. Empty text,
malformed UTF-8, JS unpaired UTF-16 surrogates, and Unicode Cc controls are invalid text. Other valid
non-ASCII scalars are unsupported syntax. Exact `latest`, `HEAD` and `HEAD-` prefixes are floating.
Range-check normalized revision decimal digits before conversion; arbitrary core components never
need bounded integer conversion. No trim, Unicode normalization, prerelease/build/comma syntax,
HEAD/latest comparison, or caller-selected comparator mode is added.

An unsupported authored ceiling refuses before activation/signing (A). An unsupported observation
remains attributable inventory but proves no compliance. Only explicit less/equal proves version
admission, after the caller establishes exact kind/tap/token identity, provenance/freshness and
selected signed policy. `not greater` is never sufficient. An earlier available-version observation
does not certify a later resolution. Real resolved candidates and every dependency admission must
be checked before mutation, including executor boundaries and retries; lexical SQL order or an
upstream outdated flag cannot substitute.

Raw-byte adapters validate UTF-8 without replacement before constructing strings. String adapters
still reject JS lone surrogates before encoding and apply identical reason precedence. Invalid-text
priority may require a validity/control scan over a caller-bounded input before a too-long result;
do not promise constant work over arbitrarily large invalid inputs. Raw wire ingress remains bounded
by its owning protocol; comparison grammar work/normalized storage is bounded by the comparison
limit. No allocation proportional to arbitrary decimal magnitude is needed.

## Exact bound recommendations and sole authorities

These are proposed engineering choices, not existing limits or upstream maxima. Upon root approval,
create **one** new sole numeric source `schema/package-version-order-limits.v1.json`, generating
Go/Swift/TypeScript constants and schema constraints from it. Proposed members:

| Member | Recommendation | Rationale |
| --- | --- | --- |
| `comparisonTextUtf8Bytes` | 256 | Retain the historical comparison proposal. ASCII supported syntax makes scalar and byte lengths agree for accepted text; still count UTF-8 bytes and validate invalid/non-ASCII ingress correctly. Caps parser work without narrowing inventory. |
| `maximumFormulaRevision` | 4294967295 | Retain the proposed uint32-sized product ceiling, exactly representable below the existing safe-integer ceiling. Compare decimal digits before conversion; uint32 arithmetic/wrapping is not an admission check. This does not limit core-component magnitude. |
| `versionCeilingsEntries` | 512 | Replace the proposed 1024: that many closed entries cannot fit the existing effective-policy aggregate node budget even with no other optional terms. Do not raise a shared security budget just to retain an unattainable per-array proposal. |

The new source may include its format revision as customary. Do not independently retype these
bounds in handwritten validators, regular expressions, consumer forms, test boundary construction,
fixtures' runtime limits or public HTTP validation. Generated schema literals/constants are outputs,
not competing authorities. Tests derive exact/one-over boundaries from the registry and independently
assert enforcement, not merely equality between two generated constants. Consumer error/help text
may display generated values; this prose is not a runtime limit provider.

Continue using `schema/effective-policy-limits.v1.json` as sole authority for inherited whole-envelope
and canonical-payload byte budgets, nesting, aggregate nodes, package identity size and safe integers.
Continue using `schema/device-authentication-limits.v2.json` for capability-carrier bounds. Inventory
continues using `schema/protocol-limits.v1.json`; its version text bound is separate and unchanged.
Do not put comparison bounds in inventory or lose a valid long observation because comparison refuses.

At the inspected base, the effective-policy registry permits 4096 value/container nodes, outer and
canonical payload budgets of 1048576 bytes, and depth 8. Its scanner does not count object keys as
nodes. Each ceiling entry costs five nodes: entry object, package object, kind, identity, maximum.
A minimal complete envelope with one signature and no other optional terms costs 27 nodes; the
ceiling array adds one. Thus 1024 entries would require 5148 nodes and are impossible; 512 cost
2588, leaving 1508 nodes for other content under that minimal envelope. These are derivations,
not extra normative limits. At the existing identity bound and proposed maximum comparison text,
a largest formula entry is 549 canonical bytes; 512 entries plus their array syntax cost 281601
bytes, below the inherited payload ceiling. Outer transport whitespace/escaping can still exhaust
ingress independently. The extra nested objects fit the existing depth budget without expansion.

A field maximum is never a reservation: existing required/allowed/prohibited, upgrade-safety,
forbidden-package/licence, tap and signature terms share the aggregate budgets. Even a 512-entry
array can be refused when other terms exhaust nodes or bytes. V4 producer/activation validation must
budget the **complete final signed envelope** before persistence/activation/signing, not only each
section or an inherited v2 projection. Preserve the last valid selection on rejection; do not truncate,
split authority across policies, drop optional constraints or partially sign. Strict v4 ingress in all
languages must apply the effective-policy aggregate budget to the complete original v4 bytes, not
borrow the larger manifest node budget or count only a stripped v2 form.

## Shared vector ownership and independently testable source slices

Protocol owns one authoritative fixture family under `vectors/`, never three handwritten language
copies. Recommended string/result fixture `vectors/valid/package-version-order-v1.json` is a closed
table of kind, exact left/right strings, expected relation and expected reason. Valid here means a
well-formed test descriptor, not that all versions compare. Carry the selected reviewed table into
this family with formula and cask instantiated explicitly for its either-kind rows. Swapped operand
cases must preserve reasons and reverse comparable signs. Lock expectations by independent review,
not answers generated by the helper.

Keep raw-byte cases in a separate shared descriptor, recommended
`vectors/invalid/package-version-order-bytes-v1.json`, with hex byte operands and expected outcomes.
Malformed bytes are decoded by each real byte adapter with no replacement. JS lone-surrogate cases
use a descriptor of UTF-16 code units for constructing the string API input, not invalid Unicode in
an otherwise supposedly valid shared JSON file. These are fixture descriptors, not new endpoint
wire records. The protocol generator owns any packaged TypeScript mirrors and verifies identity;
Go and Swift read the same authoritative inputs. Do not count a Swift String test as malformed UTF-8
boundary proof. Retain separate v4 signed-policy/canonical/preimage fixtures and authentication
candidate-binding fixtures; helper vectors alone cannot prove their behavior.

Commission slices only after freeze, with one source owner per shared generator/export/registry:

1. **Contract/generation owner:** policy-v4 schema, sole new comparison/ceiling limits source,
   separate candidate-v2 schema/new codecs and generated constants/types/exports, plus signed-policy
   and candidate-binding fixture coordinates. Preserve authentication-v2 schema and legacy APIs.
   Own generator wiring and package manifests so independent helper lanes do not race there.
   Prove reproducible generation, unchanged existing wire fixtures and schema/limit synchronization.
2. **Comparison owner(s):** separate Go, Swift and TypeScript pure implementations/raw-byte adapters,
   each consuming the frozen same limits/results/reasons/fixtures. No policy selection or product
   mutation in these slices. Shared fixture edits remain with the vector owner.
3. **Strict v4 codec/vector owner:** raw-byte preflight, exact nested keys, ordering/uniqueness,
   comparison-based ceiling validation, canonicalization, digest, v4 framing and capability refusal.
   Own the shared string/raw and v4 negative/positive fixture family; test complete ingress budgets.
   Do not weaken current v2/v3 decoders or regenerate their bytes with new meaning. Separate new
   candidate codecs must prove exact tagged dispatch/refusal and unchanged authentication-v2 proof
   framing; keep any server-only union adapter outside the unchanged legacy codec APIs.
4. **Control-plane consumer owner:** separately commission authoring/activation, restrictive
   composition, authenticated-session selection/cache, signing, offer filtering and API/UI exposure.
   Discover existing seams and freeze any additional public/data-model change before editing.
5. **Core then macOS consumer owners:** core comparator use only where platform-neutral source
   ownership actually belongs; macOS real policy ingress, durable selected floor, actual resolution,
   dependency and executor admission, and truthful capability advertisement. No assumption that a
   core repin supplies endpoint enforcement. Separate candidate-boundary tests from compile tests.

These are ownership suggestions, not a commission, new database design, route, scheduling branch,
UI copy or deployment plan. Root owns batch freeze, consumer grants, implementation launch,
activation/release policy and exact check selection.

## Consumer/pin disposition and required proof (future, not executed)

Pin order is a dependency graph, not CP -> core as a package dependency:

- Land the immutable **contract-bearing protocol** SHA first.
- Control-plane repins directly to it (Go pseudo-version/sums and CI full-SHA references).
- Agent-core independently repins to that same protocol revision, proves its compiled revision and
  publishes an immutable core coordinate before a product selects it.
- macOS then repins both its immutable core coordinate and direct protocol SHA. The direct SHA must
  equal the protocol embedded by that core release. Audit all hidden workflow, source, policy-test
  and manifest references by live occurrence count; historical task citations are not pins.
- Linux is reserved only: no package or reader is inferred, edited, or called capable.

The binding graph and pin ownership are defined in
/Users/rob/repos/brewmdm/brewmdm-agent-core/docs/dependency-pinning.md.

| Consumer/surface | Disposition | Compile/pin proof is necessary, but separate behavior proof is required |
| --- | --- | --- |
| Protocol Go | In scope for later contract/helper cut | Existing conformance still compiles; shared comparison/raw vectors, strict original-v4 ingress, complete-budget rejection, canonical bytes/framing/signature verification and old-revision refusal must execute. |
| Protocol Swift | In scope for later contract/helper cut | Generated/package compilation plus the same fixture outcomes and failable raw-byte decoding; product tests must prove they invoke strict v4 ingress rather than synthesized Codable alone. |
| Protocol TypeScript | In scope for later tooling/helper cut | Typecheck/build plus identical relation/reason outcomes, fatal byte decoding, lone-surrogate refusal, raw ingress, framing/signature and package vector export consistency. Tooling support is not console or endpoint support. |
| Control-plane | In scope for separately granted consumer work | Pin/build is not read proof. Exercise real authoring/activation/signing HTTP/service paths; reject unsupported ceiling, duplicates, excess and full-envelope budget exhaustion without partial persistence. Verify exact signed bytes retain raw maxima. Authenticated concurrent capable/incapable sessions, replay and head/cache transitions must not strip constraints, reuse stale bundles, or produce an actionable weaker offer. Identity mismatch, unsupported candidate and above-maximum candidates/dependencies must refuse; valid less/equal must remain eligible subject to other checks. UI/browser proof is separate if UI is commissioned. |
| Agent-core | Mandatory lockstep repin; runtime change only in separately granted core slice | Build, pin equality and compiled-revision assertion. If it hosts comparison/admission use, real package tests must show it reads the ceiling and rejects above/incomparable/mismatched identities. If runtime is genuinely unaffected, return a source/import audit and existing core tests proving unchanged API behavior; do not claim enforcement from the repin. |
| macOS agent | In scope for separately granted endpoint work | Product/package pin equality and build first; then exact signed v4 fixtures through real policy-fetch ingress, trust/revision/durable storage and reboot/replay paths. Exercise actual candidate resolution and dependency/executor edges with process/network fixtures: above/incomparable candidates refuse before any mutation; less/equal still require all other policy/privilege/safety checks. Policy change between observation, resolution and mutation must be caught. Unsupported v4/capability and attempted v4->v3 downgrade refuse without partial application. Capability advertisement must remain off until all those paths enforce. No Apple/live endpoint proof is authorized here. |
| Linux | Reserved, not implemented | No pin, runtime or capability claim. Existing repository state remains untouched. |

A future proof plan must include: independent RED lexical/float/overflow defect before GREEN;
order laws over independently generated coordinates/spelling variants; every reason and pair-priority
collision; exact/one-over comparison bytes, normalized revision range and entry count; long core
components beyond uint64; absent/all-zero/leading-zero formula revisions; non-ASCII, C0/C1,
malformed UTF-8 and unsupported-identical refusal; exact identity mismatch; closed/duplicate escaped
JSON keys; sorted/duplicate ceilings; complete-envelope aggregate nodes/depth/bytes; genuine signed
v4 vector verification and revision/digest/signature substitutions; and product-boundary read and
candidate-admission proofs above. Also require new-candidate bytes through **both** actual server
challenge ingress layers, followed by genuine v2 proof verification and immutable session selection:
old accepted/rejected sets unchanged; new tagged candidate rejected by old codecs; missing discriminator
rejected by the new codec; present unknown/wrong-type discriminator refused without fallback; stripped
new-capability body rejected by the legacy codec, while genuinely legacy bytes remain accepted;
unknown/empty/unsorted/duplicate/oversize capability sets; schema-ID/capability stripping (even when
the resulting legacy body is valid) and original-byte whitespace/member-order substitutions detected by
the retained digest; coherent different-candidate/digest/proof substitution rejected against the
locked challenge; expired/consumed challenges; replay/conflict and concurrent capable/incapable
sessions; old-server refusal without automatic legacy retry. Prove all old v2 signed fixtures still
verify unchanged and that the new exchange's proof protocol byte remains `02`, not a fabricated v3.
Derive boundary sizes from sole authorities. Neither a green schema validator, helper-only result,
HTTP success nor repin alone satisfies these obligations.

## Release consequences and explicit exclusions

The new policy-v4 schema/payload hash revision intentionally changes canonical bytes/digests and the
policy signed protocol frame. The separate tagged candidate-v2 identity produces distinct original
request bytes/digests but leaves the authentication-v2 signed frame protocol byte and proof semantics
unchanged. Retain old policy-v2/v3 and authentication-v2 artifacts, accepted sets and APIs unchanged.
Inventory content/hash revisions, trust bootstrap/transition, operation offers and version-lock
advisory/receipt semantics do not change.
If a product needs an additional public contract, stop and return a separate design question rather
than smuggling it into an existing record. No all-feature implementation, migration, pin update,
release tag, deploy, Apple/provider call, live test, GUI action or adoption-provenance decision is
part of this batch. BMC-0115 (adopting existing installations with durable provenance) stays separate.

After approved source, schema, limits, generation, codecs and vectors exist, the protocol cut owner
must refresh package/release artifacts with `just release-prepare` and run required protocol gates
under a new implementation grant. The release archive includes documentation, so this untracked
draft is not a landable docs-only commit without that refresh. This lane deliberately leaves the
archive untouched and runs no gates. Root reviews/finalizes this document before the first schema
edit; the reviewed computation alone does not authorize signing or activation.
