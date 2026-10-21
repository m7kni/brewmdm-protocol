# Protocol batch: parallel macOS device facts v2 with prefix observations

## Frozen identity and immutable v1

This corrected batch is frozen BEFORE schema/binding edits for BMP-0030 (macOS facts v2 with optional fixed prefix observations), a prerequisite of BMC-0103 (lifecycle deadlines and prefix drift). It supersedes only the rejected same-ID proposal; that unlanded tree and its evidence remain preserved. The immutable-schema-ID policy is binding. No exception or compatibility-policy edit is authorised.

Add a distinct schema `schema/device-facts.v2.schema.json`, schema ID `urn:brewmdm:protocol:device-facts:v2`, and exact wire hash revision `brewmdm.device-facts/v2`. Export distinct `DeviceFactsV2` roots and `DecodeDeviceFactsV2(raw []byte)` in Go, `DeviceFactsProtocolV2.decode(_ data: Data)` in Swift, and `decodeDeviceFactsV2(raw: Uint8Array)` in TypeScript. These are parallel additive APIs, never aliases of the v1 root.

Preserve the CURRENT consumed device-facts v1 schema/ID/hash revision, handwritten decoder bodies, generated declarations/encoding, old vectors and accepted documents. Preserve its already-shipped privacy/profile optionals; do not restore the original August shape. V1 refuses a V2 revision and V1 plus prefix member. V2 refuses V1 even when a prefix pair is supplied. V2 without a pair is still V2. No fallback, revision rewrite, pair stripping, transformed-byte V1 validation, old-record relabeling or rehashing is permitted.

## Exact v2 record

V2 carries the same complete required macOS facts fields, required-nullable fields and common OS/hardware/runtime/security/profile meanings as consumed v1, plus the existing optional daemonPrivacyGrants/configurationProfiles and one new optional top-level `homebrewPrefixObservations` object. `operatingSystem.name` remains exactly `macOS`. There is no platform union or Linux vocabulary.

When present the pair has exactly two required keys, `optHomebrew` and `usrLocal`. Each is exactly `present`, `absent`, or `undetermined`. Explicit null, missing side, wrong scalar/array, unknown state/key and raw duplicate/escaped-duplicate keys are refused. Omission means not collected; undetermined means the approved observation was attempted but could not decide that side. Neither is absence. Preserve sides independently. No path, error text, package claim, separate time, identity or authority is added. Collection time is the containing record's `collectedAt`.

Add standalone `HomebrewPrefixObservationStateV1` and `HomebrewPrefixObservationsV1` pair APIs; their suffix versions the pair, not the containing facts record. Swift supplies an explicit public pair initializer. Reuse unchanged common nested v1 types. V2 root encoding preserves required nil values as explicit null, using omission only for optional members; do not use inheritance/embedding that leaks the v1 discriminator.

## Sole bounds, raw strictness and generation

Reuse UNMODIFIED `schema/device-facts-limits.v1.json` as the sole numeric source for both records, with its existing generated Go/Swift/TS limit exports. No v2 limits file, copied numeric constants, enlarged byte/node/depth/profile/skew allowance or decoder clock check. Entire V2 documents, including the optional pair, fit the existing envelope.

Append distinct V2 functions in the same handwritten decoder files to reuse unchanged raw/exact/date/text/profile helpers. Leave V1 decoder bodies untouched; repeat a small V2-specific validation block where necessary rather than refactoring V1 or validating transformed bytes. Raw preflight still rejects malformed UTF-8, BOM, surrogates, duplicate keys and resource overflow before lossy decoding.

Append V2 schema fingerprint input to the existing generator WITHOUT deriving a nonexistent v2 limits path. Append V2/pair declarations in existing combined generated files, retaining all existing v1 APIs/encoding and limit exports. A combined source fingerprint may change. Regenerate by existing recipes, never hand-patch generated output or add another generator.

## Vector, installed package and release closure

Add one shared valid `vectors/valid/device-facts-prefix-observations-v2.json` and byte-identical TypeScript mirror. It uses V2 revision, explicit nullable keys and representative present/undetermined states. Keep ALL old vectors byte-identical; do not include the rejected v1-named prefix vector. Schema conformance selects the V2 schema explicitly without changing the legacy V1 table.

Expose the exact new vector through the existing TypeScript manifest exports and explicit package-entry/export allowlists. Preserve every old entry/export/assertion; no wildcard or baseline bypass. Existing root inventory exports carry the new decoder/type, so no new package subpath or facts-schema npm export is required. Extend the existing isolated installed-package consumer exercise to import the actual packed V2 vector plus both root decoders, verify V2 pair retention and V1 refusal. Workspace-only success or export-string checks do not replace this installed-artifact boundary.

Run the existing generation and `just release-prepare` recipes. The current-input tracked package/checksum manifest must agree with the reconstructed source archive. No historical checksum restoration, external release overwrite, tag move or guessed semantic-version bump is authorised. A future semantic release is distinct from this immutable-SHA source/package cut.

## Explicit consumer dispositions and rollout order

The protocol writer does NOT implement consumers, repin products or deliver prefix detection. Future receiver work requires a small CP-local validated tagged-value adapter: bound raw bytes, peek only exact hashRevision, call exactly the selected V1 or V2 strict decoder on ORIGINAL bytes, reject unknown/malformed revision or branch failure without fallback. Marshal only the actual validated alternative; an invalid zero value cannot fabricate a variant. Content identity remains SHA256(original HTTP bytes), not JSONB/API reserialization.

Apply that receiver adapter to ingress/current facts reads, MDM full-facts read and external metadata full-facts projection; re-inventory actual production decoder sites at admission. Preserve common privacy/profile/serial/model/OS, timezone, group and summary meanings. Owner facts and POST OpenAPI use oneOf two closed components with disjoint const revisions; console uses exact V1|V2 parsing, never V1 plus an unrestricted optional field. Update actual owner fixtures/derived clients as required. Raw facts/export preserve the real revision/pair/omission and existing observation provenance. No new export fields or freshness promise.

Existing JSONB observation/head storage supports both revisions: no migration, backfill or new table is allocated. Replay preserves original observation/times; same-time different bytes conflict, including cross-version differences; newer reports replace the WHOLE head. Newer V1, V2 omission or V2 undetermined removes prior current dual classification without filling from retained history. Old V1 remains V1 forever.

Lifecycle classification uses one validated current head and the existing single database policy/evaluation snapshot. Both present on current V2 is affected; current determinate with at least one absent is not dual; absent/invalid/unsupported/omitted/undetermined/stale/future is unknown. Inclusive stale cutoff, future-as-unknown, independent existing bounded affected/unknown rows, truthful truncation/provenance and no fleet-clean inference remain. Preserve existing deadlines/package/device links and actual navigation. No prefix policy/group/ownership/execution authority.

After protocol qualification, the CP receiver arm and shared-core arm may be prepared independently. Receiver availability AND matching validated immutable core both precede any V2 producer release. Core repin/gate/publication still needs its separate owner grant. Later macOS collector/reporter must change result/payload/strict decoder to V2, map the existing landed nonroot P-I primitive exactly once per collection, retain required nulls and attempted-undetermined, and preserve identical bytes/time across credential retry. No V1 downgrade/recollection on unsupported receiver, new schedule, privilege or probe rewrite. Linux product v2 work stays excluded; this macOS record number does not admit that programme.

## Discriminating qualification and limits of acceptance

Extend existing conformance tables: semantic new-coordinate absence RED; compact V1/V2 acceptance/refusal matrix; optional/nullable shape and representative independent states; raw duplicate/escaped-duplicate revision and pair; existing resource/scalar/profile limits at a supported V2 boundary, not false refusal from absent API. A small deliberate defect witness may establish a new negative where needed; no permutation campaign, new fuzz/property framework or repeated probe qualification.

Qualify generated parity, actual installed-package V2/V1 behavior, vector/archive parity and release checks. Focused Node checks use the declared installed compatible Node. Independent guarded source review and exact corrective-delta CodeRabbit must resolve valid majors. The root full protocol `just ci` gate, including Linux Swift, remains mandatory before push; compatible Node gate-selection permission is separately held and is not supplied by this document. Review-only rejected-candidate anchors are NEVER implementation/landing ancestry.

Actual CP HTTP→PG→owner raw digest/replay/revision replacement and every full-reader/export/strict-console projection, then real browser entry/device link/replacement evidence, remain future feature obligations using existing thin test infrastructure. No production development-auth switch, general-purpose environment, live agent or deployment is commissioned. This batch alone proves no core release, collector delivery, consumer readiness or product/live acceptance.
