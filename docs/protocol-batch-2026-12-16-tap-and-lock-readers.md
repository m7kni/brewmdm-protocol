# Signed tap snapshots and group lock visibility

Design only. This packet allocates one additive protocol cut with two separate readers. It neither publishes policy nor enables a reader. Require hosted and independent defensive review of this exact packet before changing the wire. Repeat both on the implementation before use.

## Allocation

Keep the existing authentication challenge, proof v2, session and `GET /agent/v1/policy/effective`. There is no new topic for group resolution. Use `urn:brewmdm:protocol:` followed by the identifiers below for both `$id` and `schemaId`. Each new schema lives at `schema/<topic>.v<number>.schema.json`.

| Authenticated tier | Candidate | Policy | Evidence |
| :--- | :--- | :--- | :--- |
| Ordinary (O) | Existing untagged or tagged through `reader-capability-candidate:v6` | Existing selection, including `effective-policy:v9` | Existing evidence only |
| Private taps (T) | `reader-capability-candidate:v7` | Existing `effective-policy:v8` | `tap-trust-application-report:v2` |
| Group projection (P) | `reader-capability-candidate:v8` | `effective-policy:v10` | Existing assignment receipt only for `assigned` |

Candidate v5 already admits lock visibility. Candidate v6 and policy v9 belong to [local writes](protocol-batch-2026-12-15-forwarded-local-homebrew-writes.md). Neither an omitted assignment nor an explicitly seeded one says that the issuer evaluated groups. Both policy objects are closed. Only P needs a new signed format. T uses the unchanged v8 trust schema and the [private report design](protocol-batch-2026-12-15-tap-trust-delivery.md). Keep its required v7 token rather than weakening v7 to admit a Mac without tap support. Candidate and policy version numbers are independent.

### Exact reader sets

Use the v6 closed candidate fields `schemaId`, `deviceId`, `keyId`, `readerCapabilities` and existing UUID checks. The following lists are in strict UTF-8 byte order. Reject duplicates, unknown tokens, unsupported combinations and wrong tags before minting. Do not sort input, infer support from the tag alone or retry another parser.

- T has the v7 vocabulary, in order: `local-homebrew-writes-reader/v1`, `managed-scripts-reader/v2`, `managed-tap-trust-reader/v2`, `upgrade-safety-reader/v1`, `version-ceilings-enforcement/v1`, `version-locking-visibility/v1`. The schema requires the tap token. The supported Mac session sets are exactly the ordered subsequences containing both the scripts and tap tokens. Require safety, ceilings and visibility respectively for any corresponding term present. The local token cannot put a deny into v8. Reject a selected deny, even with that token. Never translate a v1 tap claim or report.
- P has exactly the array `["local-homebrew-writes-reader/v1","upgrade-safety-reader/v1","version-locking-projection-reader/v1","version-locking-visibility/v1"]` in that order. Require this array in the schema and strict codecs even for `none`. The new projection token makes the tier distinct after authentication. P includes no tap, ceilings or script reader. Reject a selection requiring any of them. Preserve safety and the optional deny unchanged.

Retain the v2 proof body digest: SHA-256 of the exact validated request bytes, unpadded base64url. The separate set digest is lowercase hex SHA-256 over the existing device-authentication frames of `brewmdm.reader-capabilities/v1` then each ordered token, without the tag. It is a cache key, not authority. Preserve earlier sets, domains, digests and rejection behaviour. Carry the authenticated tier and complete set through challenge storage, session issuance, reuse and policy selection. Never union sessions. Refuse a combined T and P requirement before publication. Never strip a selected term to fit a reader. Keep unnegotiated Brewfile trust refusal, even for empty or null trust.

### Fleet exclusion

T and the fleet forwarded-write deny are mutually exclusive. Only an existing, explicit server-side decision by an administrator authorised for both policy publication and the fleet setting may commission T for the targeted enrolment. Require that decision to cover the fleet exclusion. A tap list, endpoint claim, challenge, session or GET cannot create or expand that intent. Without such intent do not commission. A T session conveys reader support only. It cannot by itself block a setting change or authorise a snapshot.

Use no separate reservation. Serialise all writers of commissioning intent, first issuance, teardown and `homebrew.allowLocalWrites` on the same fleet settings lock through commit. Read current state after locking. Require the targeted intent and authoritative `true` at initial mint and again at first issuance. Recheck targeting, lifecycle and policy selection, including any intervening withdrawal. Never commission over a retained deny. First require verified application of a newer local-write-capable policy removing that restriction by omission. Unknown state blocks commissioning.

Commit commissioning with the first usable signed T bundle, head and delivery in one transaction. No bytes, cache entry or other usable authority may escape before commit. Before issuance a deny may win even with a minted session. Refuse that session's T fetch if it does. An aborted first issuance leaves no exclusion. Cancel pending intent only under the same lock with durable proof that no T authority was issued or exposed. A missing acknowledgement is not proof. Treat uncertain commit or exposure as commissioned until resolved. Require the setting to remain `true` and recheck the commissioned binding under the same lock at subsequent mint and issuance, including reuse. Withdrawal of intent after commissioning requires signed empty trust, not ordinary fallback.

Reject a change to `false` before saving it if any commissioned or possibly exposed enrolment remains, including lost responses and offline Macs, regardless of advertised local token. Keep the previous setting and explain the conflict. Session expiry, failed fetch, missing report, generation rotation and signed empty trust do not release the exclusion. Release only after verified teardown invalidates that enrolment's cached authority and pending work. Test unauthorised claims, both commit orderings, revoked intent after mint, interrupted issuance before and after commit, and an offline commissioned Mac.

## Signed bytes

For T keep `protocolVersion: 8`, `schemaRevision: brewmdm.effective-policy/v8` and mandatory `tapTrust`, including explicit empty withdrawal. Validate all v6 inherited sections including script contexts. Commit to the exact ordered entries and provenance under the [tap selection rules](protocol-batch-2026-12-15-tap-trust-delivery.md). Missing trust is invalid. No local write or group projection field is legal.

For P copy the closed v9 envelope and payload definitions with the v10 identifier, `protocolVersion: 10`, `schemaRevision: brewmdm.effective-policy/v10` and one required payload string `versionLockProjection`. Use the existing `versionLockAssignment` definition without change. Enforce the following in schema and codecs, including on restore:

| Value | Distinct active manifest digests | Assignment |
| :--- | :--- | :--- |
| `assigned` | One | Required advisory v1 object for that exact digest and snapshot |
| `none` | Zero | Forbidden. Only this state records withdrawal |
| `conflict` | More than one | Forbidden. No selection, not withdrawal |

Reject null, missing state, unknown values and contradictory pairs. Require the assignment's visibility capability and matching effective revision. Use the actual issuance instant in UTC at database precision for its RFC 3339 `issuedAt` and Unix seconds for the envelope. No synthetic assignment, missing-data state, priority override or enforcement. Neither absence nor conflict creates an assignment receipt target.

For both use the existing policy canonical quoting, sorted member names, unchanged array order and omission rules. Preserve present empty arrays where legal. Hash the entire canonical UTF-8 payload with SHA-256. Check the unpadded base64url digest and byte length against the envelope. Frame each item separately with its unsigned big-endian 16-bit byte length, in this order:

1. ASCII `brewmdm.effective-policy`, then one version byte (`08` for T or `0a` for P, hex).
2. Decoded instance UUID, then decoded device UUID.
3. Baseline revision, effective revision, signing key epoch, issuance seconds, each unsigned big-endian 64-bit.
4. Raw payload digest, then payload byte length as unsigned big-endian 64-bit.

Do not sign a reduced inherited view. Keep policy key purpose, trust chain, epoch and P1363 checks. For T and P require exactly one signature entry and require its `epoch` to equal `signingKeyEpoch`. Verify it under the trusted active key before deriving identity. Reject extra entries even when individually valid and ordered. Enforce singleton membership at final encoding, ingress and restore, never by filtering. This is a tier restriction, not a change to predecessor codecs or schemas. The operation identity pairs `effectiveRevision` with `authenticatedEnvelopeDigest`: unpadded base64url SHA-256 of those framed bytes immediately followed by the compact UTF-8 JSON signature array, keys `epoch` then `signature`, no whitespace. No extra frame, transport hash, reader digest or new signature. The version and signed payload establish the projection, not the session itself.

### Private evidence

Use the exact closed [report v2 fields and observation rules](protocol-batch-2026-12-15-tap-trust-delivery.md) on `POST /agent/v1/tap-trust-application-reports`. Require a T session and the matching active enrolment, selected and delivered T policy. Only `verified` carries `appliedTaps`, a required ordered subsequence of signed rows mapped to `{repairKey,remote}`. Accept explicit empty. Derive each unpadded base64url key by hashing ASCII `brewmdm.tap-trust-repair.v2`, one zero byte, the decoded authenticated envelope digest and ASCII canonical identity together with SHA-256. Reject collisions across the whole intent, duplicates, reordered rows and any remote mismatch. No literal identity member. `unavailable` forbids rows. Never convert a failed check to verified empty.

Bind admission transactionally to the issued identity and observation window. Identical retries preserve receipt time. Only newer observations replace evidence. A newer unavailable result or changed selection invalidates comparison. This is historical evidence only, never current trust or permission. Keep assignment receipts, ordinary acknowledgements and installed inventory separate.

## Immutable enrolment binding

For T and P bind `(instanceId, deviceId)` permanently to one verified pair of MDM device enrolment UUID and authentication generation UUID. Establish that association at fresh enrolment, not on first policy fetch. Require proof of a fresh agent UUID for that lifecycle. Never repurpose an existing or historically ambiguous UUID, even if only the generation changed. Neither policy signs the pair directly. This unique mapping is therefore a prerequisite, not a deduction from a signed device ID.

On control, `setupbinding.Probe` alone is insufficient. Serialise each T or P authority decision with every writer that can change eligibility in the database transaction doing the work. Lock the existing `managed_endpoints` row for update and take the existing channel transaction lock. Hold both through commit. All correlation writers, including the actual device reconciler, must lock every old and new affected endpoint and channel before clearing, inserting, moving, deleting or changing status or confidence. An insert on another channel for the same agent must contend on that agent's endpoint even when no competing correlation row exists yet. All generation, enrolment and other eligibility writers must take the same channel lock and lock all affected endpoints, including when rotating or retiring a binding.

Discover lock targets only as hints. Lock endpoints in stable UUID order and try channel locks without waiting. On contention or a changed target set abort and retry from fresh state, never proceed with partial coverage. After locking, read current committed state in a fresh statement snapshot, including all competing channels for the agent. Recompute writer decisions under the locks. A pre-lock repeatable-read snapshot, even after waiting, cannot establish currentness. Confirm the unique verified channel is the locked one. Require `setupbinding.Probe` to return `Eligible` with both values matching the immutable association. Reject any competing verified or high-confidence mapping. Busy, missing, ambiguous, changed or failed lookup refuses authority, never unbound success.

At challenge creation capture the pair alongside device, key and candidate. At proof redemption recheck it and copy it unchanged to the session. Recheck the session against the active pair before each GET, including retries, before head reuse or signing and through delivery recording. Persist the original pair with issuance and delivery. Never attach an existing revision to another generation. At private report or projected assignment receipt admission, including retries, require the same live check and exact equality across session, original issuance, delivery and evidence. Never carry comparison or receipt status forward across rotation.

On the Mac require an independently verified local enrolment binding to that same pair and unique agent identity. Bind credentials, the winning GET, accepted bytes, cached observations and queued evidence to it. Revalidate against current trusted lifecycle state at mint, retry, acceptance, restore, use and upload, including after asynchronous work. Serialise final checks with lifecycle invalidation. Reject stale completions. On change invalidate old credentials, pending work, cached authority and evidence. On uncertainty deny use, including offline restore. A stored pair cannot prove its own currentness. A fresh session, delivery row, key or revision cannot repair UUID reuse.

These are commissioning gates, not claims about existing session fields or Mac visibility. If either side cannot verify the pair, including independent generation rotation with unchanged agent UUID, keep both tiers off. Require fresh enrolment with a new agent UUID after rotation. Exercise rotation between challenge and mint, during GET and receipt admission, on 401 replacement and before restart, including a same-UUID attempt and a busy probe. Race the real reconciler against mint, issuance and receipt admission in both commit orders, including a status-only change, reassignment and competing insertion on another channel. Require either a valid decision through commit or refusal. Before commissioning exclude old or bypass writers across settings, lifecycle and policy paths. Do not roll back to such writers while authority or exclusion can survive.

## Issuance and downgrade

Under the device head lock validate the actual highest issuance before filtering by today's baseline, reader or key. Verify original coordinates, tier, set digest, original baseline, epoch, signed bytes, transport, digests and assignment storage together. Distinguish never issued from missing or corrupt data. Fail closed on unverifiable history or a coordinate collision. Keep legacy explicit assignments at their original revision only. Preserve ordinary preissue and refusal rules.

Require a valid ordinary baseline. For P resolve before reuse on every fetch in one coherent database snapshot. Use the active endpoint and current committed group memberships. Select the latest revision per group before filtering withdrawals. Count distinct non-null digests before joining manifests. Validate every referenced immutable manifest, canonical digest, source and snapshot, even in a conflict. Missing or corrupt facts, query failure and baseline conflict cannot produce `none` or `conflict`. Equal digests coalesce. For T resolve all delivered contributors before deduplication, including withdrawals.

Compare the full selected intent, tier, reader digest and usual baseline, key and setting invalidators. Include P state and selected digest and snapshot, or T provenance. Reuse only the identical current head with its original bytes and time. Otherwise allocate the next effective revision, rebinding any assignment. Keep the policy-changed guard. Commit head, bundle and any projected assignment together or roll back. Never revive an earlier bundle after an intervening issuance. Keep projected and legacy assignment representations mutually exclusive. Only the exact assigned tuple can have a current assignment receipt.

Bind each credential to its immutable candidate and enrolment. Use the session of the actual successful GET on both sides, not a recent mint, requested configuration, upload credential or compiled reader list. On first 401 discard body and context, invalidate only that credential and retry once with a replacement for the same binding. No intentional downgrade. A replacement can have a different authenticated tier. Apply the following only after normal verification and durable acceptance:

| First GET | Replacement GET | Result |
| :--- | :--- | :--- |
| P, 401 | O with eligible ordinary v9 | Ordinary only. No evaluated withdrawal |
| O, 401 | P with assigned v10 | Record that assignment |
| P, 401 | P with `none` v10 | Record evaluated absence |
| T, 401 | O or P after tap commissioning | Refuse replacement policy. No trust reset or private report |
| Any, 401 | Second failure, failed mint, unknown context or changed binding | No transition or receipt |

Reject mismatched responses, including v9 on P from an older GET node and v10 on O, even at higher revision. An older issuer refusing a new mint supplies no evaluation. Do not negotiate down on transport, decoding or verification failure. After tap commissioning accept only T, including signed empty decommissioning. Enrolment teardown invalidates authority. Never reuse a signed device UUID across enrolments.

Use origin-only authenticated GET, no-store both ways, shared cache bypass and disabled local caching. No 304, known cache hit, offline fallback or non-200 establishes a fresh answer. A signed observation is as of its revision, not proof of live absence. An unseen valid higher revision replay cannot be distinguished by signature alone. Without origin isolation keep advertisement off.

Serialise acceptance across tiers. Persist verified bytes, binding, original reader context and revision floor atomically before reporting. Reject rollback and equal-revision differences. Identical replay is idempotent. Retain last verified P evidence separately from the ordinary head. A newer O success leaves P historical, even if O carries an explicit legacy assignment. Failure means unavailable, not withdrawal. Conflict suppresses any prior selection without implying withdrawal. On restart verify original bytes under original tier, trust and binding. Never recover absence from a missing row or migrate receipts.

## Codec and vector boundary

Generate candidate, report and policy models and constants from the schemas before adding strict adapters. In Go extend `go/deviceauthv2` beside candidate v6 and `go/protocol` beside the v9 bundle and tap terms. In Swift extend `BrewMDMProtocol` beside `ReaderCapabilitiesV2`, `EffectivePolicyProtocolV9` and `TapTrustProtocol`. In TypeScript extend `reader-capabilities-v2`, `effective-policy-v9` and `tap-trust` with distinct versioned exports. Keep existing entry points closed. Provide candidate encode, decode and both digests, complete policy transport encode and decode, canonical payload, signature input and verification, authenticated identity, report encode and decode and binding checks in each language. Parsing alone never selects trust.

Reuse `device-authentication-limits.v2.json`, `effective-policy-limits.v1.json`, `tap-operation-limits.v1.json`, `tap-trust-limits.v1.json` and all inherited term limits. No new numeric bound. Enforce raw budgets before parsing and aggregate budgets jointly. Reject malformed UTF-8, duplicate or escaped member names, unknown members, forbidden nulls, trailing data, unsafe or noncanonical integers and excess depth, nodes or bytes. Never truncate.

Require shared synthetic fixtures under `vectors/` for all three public codec surfaces:

- `reader-capability-candidate-v7.json` and `reader-capability-candidate-v8.json`: exact raw bodies, body and set digests, whitespace-only body change, old-tag refusal, wrong order, duplicate, missing required token, mixed tiers and unchanged legacy digests.
- `effective-policy-v8.json` and `effective-policy-v10.json`: original transport, reader set, canonical bytes, byte length, digest, framed hex, public verification key, signatures and operation identity. Cover empty trust, provenance alone, legal omitted versus empty arrays, every projection state with and without deny, and assignment rebinding. Mutate each frame, state, assignment, inherited context, signature set, key, binding and tier independently. With an unchanged valid active signature, prepend a valid older signature, then alter that older entry. Reject both before deriving identity or repair keys. Reject malformed raw cases and every applicable limit plus one. Check limits against their files in each language.
- `tap-trust-application-report-v2.json`: paired issued bytes, derived keys, exact and subset observations, unavailable, foreign policy, wrong remote, reordered and repeated keys, literal identity and v1 rejection. Exercise collisions separately with a controlled digest seam.

At consumer boundaries require authenticated retry and mixed-node cases above, concurrent fetch and restart, corrupt head with changed baseline, assignment to absence to conflict and back, stale receipts, provenance change and unavailable superseding verified. Keep script execution refused. No new script context, reader v3, grant, process path or privilege belongs to this cut.

Only the design archive checksum changes here. The later wire cut changes the package and source checksums. Land one reviewed protocol revision before repinning control module and CI references and agent core. Align the Mac and Linux direct and embedded pins with that core release. Check old-reader rejection and no new advertisement on core and Linux. Require passive Mac restore and issuer evidence on matching pins first. Deploy compatible mint and GET support everywhere before any separate Mac advertisement. T remains withheld until all inherited and managed-path prerequisites in the tap design hold. P does not depend on T activation.
