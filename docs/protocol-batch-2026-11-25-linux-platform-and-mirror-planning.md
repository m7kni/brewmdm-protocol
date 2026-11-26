# Protocol batch design: Linux platform, offline mirror and attestation configuration

## Status and cut boundary

> Sections 1 and 2 are superseded where they disagree by the
> [Linux custody and security facts batch](protocol-batch-2026-11-26-linux-custody-and-security-facts.md),
> which moves the facts discriminator from `security.platform` to a top-level `platform`.

This document freezes the design boundary for protocol #61 (platform custody) and #60 (Linux
security facts) for review. It succeeds the [August assessment](protocol-batch-2026-08-21-linux-device-security-and-custody.md)
without rewriting that historical record. The Linux runtime is in scope again; the paired wire cut
is still held. The old assessment targeted facts v1 and proposed editing existing schema IDs. Facts
v2 now exists and the [compatibility policy](compatibility.md) requires new IDs for changed closed
records. Use the successor identities below. Do not reinterpret any old revision.

The two enterprise sections are aligned plans, not a commission to cut: control-plane #1079 (offline
mirror manifest) and #250/#1091 (attestation configuration). Each has its own review and evidence
barrier. A single immutable SHA and one repin per consumer are preferable, but a ready section must
not carry a speculative Linux shape or an unreviewed trust change just to meet that schedule. Root
owns whether to wait or split a ready section into its own cut. No schema, limits, generated code,
parser, fixture, consumer pin, exposure, deployment or package release changes in this design.

## 1. Platform custody

The closed platform vocabulary is `macos | linux`. Values are case-sensitive, with no alias,
normalisation, default or unknown fallback. An enrolment authority pair is *required* and non-null
in the new records. Today there is exactly one evidenced pair: `macos` with
`system-keychain-root-helper/v1`, the actual P-256 identity in the System Keychain backed by the
macOS signing-only helper. The existing `/opt/homebrew` prefix rule still applies. There is **no
valid Linux authority pair**: no wire sentinel, empty string, null, macOS literal or guessed file,
keyring or hardware-backed literal. A syntactically valid Linux platform/prefix proposal is not proof
of custody. Maintain the existing early Linux consumption-challenge refusal and completion check;
any new interactive claim carrying `linux` must fail before pending claim/challenge allocation.

The applicable new records below are held together. Each is closed. Members other than the
listed additions stay as in the predecessor; the HTTP receipt and local binding are consumer
records, not protocol schemas today.

| Boundary | Required members and proof |
| --- | --- |
| `device-enrollment:v3`, `$defs.interactiveClaimInitiation` | New interactive initiation only. Keep `messageType: interactive-claim-initiation`, require `protocolVersion: 3`, and add `platform` and `deviceIdentityCustody`. The endpoint takes the value from the actual key backing. Strictly validate then retain the exact pair with the raw claim `bodyDigest` for preapproval; the verifying key remains the claim's key. Claim-created, status, approval, preapproval proof and consumption-challenge reference records remain in their existing shapes, without duplicate fields. Legacy v1/v2 claim messages do not acquire a pair by implication. |
| `device-enrollment-record:v2` | Closed required pair `platform`, `deviceIdentityCustody`. The same pair table governs each new enrolment shape, not a pair of independently selectable strings. |
| `device-enrollment-platform-prefix-proposal:v2` | Required `platform`, `deviceIdentityCustody`, `homebrewPrefix`. Compare the pair with the retained claim before allocating a new commitment challenge. Bind the unmodified proposal bytes with the existing SHA-256 `bodyDigest`. The platform-specific prefix policy is not softened; a future Linux path must prove its real prefix separately from custody. |
| `device-enrollment-commitment:v2`, `challenge` and `submission` | Add `deviceIdentityCustody` to both exact key sets and echo the exact triple. Require `protocolVersion: 2` in each; retain the existing signed domain and registered method/route, with the changed version in its signed frame. Insert one UTF-8 custody frame immediately after `platform` and before `homebrewPrefix`; retain length-prefix encoding and all other frame positions relative to each other. Compare with locked claim, challenge, proposal digest and key before accepting. Never retry a failed v2 proof as v1. |
| Completion receipt and endpoint binding | New receipt shape repeats `platform`, `homebrewPrefix`, `deviceIdentityCustody` from the immutable completion row, including replay. Compare the receipt to local claim, proposal, commitment and key before publishing a versioned, device-key-signed local binding (`enrollment-binding.v5`, domain `brewmdm/enrollment-binding/v5` with the existing NUL separator). No conversion of legacy v4 bindings to evidence-bearing v5 bindings. Treat authority versions in later verified sessions as governed by the existing lifecycle rules, not as authority to replace the pair. |
| Claim, challenge, authority receipt and managed endpoint in the control plane | Under the existing transaction and locks, check all equalities before consuming a challenge, writing a receipt or changing endpoint state. Persist the exact pair or triple where applicable. A duplicate request can replay only its original receipt when the request fingerprint, device, key, claim, triple and proof context match; a mismatch conflicts without replay or writes. Facts, connection metadata and operator labels cannot change enrolled authority. |

New schema IDs use `urn:brewmdm:protocol:` with the names/versions in the table. Dispatch on
`protocolVersion` for initiation and commitment, and on the held claim/commitment revision for
the proposal and receipt. The new proposal's required field set also distinguishes it from v1.
In every case strictly decode the original bytes with exactly the selected decoder, with no
fallback. The commitment's version frame, custody frame, proposal digest and signature change;
old and new signed bytes deliberately cannot cross-verify. Keep old proofs, receipts and local
bindings in their original contexts. No change to the signing-purpose set, session or key-rotation
messages, pre-authorised enrolment contract (not re-enabled here), or current legacy proof tuples.
Review transport dispatch and legacy interoperability before cutting; no mixed-revision completion.
The new commitment frame count belongs to `schema/device-enrollment-commitment-v2-limits.v1.json`;
inherit the frame/prefix and ingress bounds from `schema/device-enrollment-commitment-limits.v1.json`
and the existing claim/authentication ingress bounds for those contexts. Custody is a constant per
branch, not an open-ended string supplied by an operator.

**Distinguish classification from signed enrolment.** The owner approved a one-time `macos`
classification for the existing legacy macOS cohort in control-plane #236 (platform migration).
Record that it came
from the migration rather than a signed enrolment. Preserve existing signed platform and prefix
values, and retain approved legacy macOS behaviour; do not fill a missing prefix or custody
value, rewrite old proofs or receipts, or let the classification satisfy a new authority check.
Rows outside the known cohort do not get a platform default. The old claim-level custody constant
was assigned by the server in `internal/endpoint/initiation.go`. A future valid commitment signature
proves key possession and binds the custody declaration, not independent attestation of where the
key lives. The new authority check needs the reviewed producer and exact proof context. No real
Mac needs re-enrolment for the classification.

**Resume bar.** The eight native host/full-VM cells in the macOS-agent's cell specification
(Ubuntu, Debian, Rocky and Fedora across x86_64/aarch64) must all prove the same separately reviewed
Linux custody mechanism. Under the real non-root service principal, require the public X9.63 P-256
point, genuine P1363 signatures for the existing closed purposes, identity continuity after
restart and reboot, correct peer boundary where applicable, safe durable storage and fail-closed
absence/corruption/replacement. No private material in artefacts. Review the actual signing path,
filesystem and crash-safety cases and exact literal before naming it. No Secure Enclave, TPM,
remote KMS, escrow or new privilege branch. A compatible binary in a container proves none of
these properties.

## 2. Device security facts

Plan a new `urn:brewmdm:protocol:device-facts:v3` and `hashRevision: brewmdm.device-facts/v3`.
Facts v1 and v2 stay valid as their own historical macOS records, with identical canonical bytes
and digests; they are not repaired or rewritten into v3. In v3, `security.platform` is required
and selects a closed branch, with exact pairs `operatingSystem.name: macOS` / `platform: macos`
and `operatingSystem.name: Linux` / `platform: linux`. A crossed pair, missing or unknown
platform, or wrong branch key refuses the entire report. After strict decode, require the v3 report
platform to match immutable signed endpoint platform before insert *or* replay; neither a facts
report nor the legacy cohort classification supplies missing signed platform. Approved legacy macOS
reads and historical replay keep their original evidence and version context, without deriving new
authority from that classification. Facts never authorise a privileged action.

The macOS branch has required `platform` plus the v2 required members unchanged:
`systemIntegrityProtectionEnabled`, `fileVaultEnabled`, `gatekeeperEnabled`, `firewallEnabled`
(`boolean | null`), `secureBoot` (`full | medium | none | null`) and `xprotectVersion` (bounded
non-empty string or `null`). The optional `daemonPrivacyGrants` and top-level optional
`configurationProfiles` keep the exact v2 shape and absent-versus-null semantics, macOS only.
The fixed `homebrewPrefixObservations` pair is also macOS-only: it observes the two macOS roots,
not a Linux prefix. Required macOS null means applicable but not collected, never false. Keep
v2's common shape; a prefix observation remains separate from enrolled prefix.
`schema/device-facts-limits.v1.json` owns the inherited envelope, UTF-8, node, depth, quantity,
profile and future-skew bounds; no enlargement by design. Verify the new canonical bytes and
hash revision in every language without perturbing existing vectors. Keep the control-plane
observation identity as SHA-256 of original HTTP bytes, not reserialised JSONB. New observations
replace the whole current head; neither missing branch data nor an older revision fills a newer
observation. This needs no per-field schema migration.

**No Linux security variant is accepted yet.** There is no shipping Linux security or custody
collector in the examined Linux checkout. The offline observe CLI is independent: inventory and
local observations only, no device-facts report, enrolment, service privilege or generated Linux
branch. Do not cut an empty branch, a nullable superset, or an all-unavailable posture document to
claim the variant exists. The collector design to review is a bounded read under the shipping
non-root service principal on each supported host/VM: read the native kernel interface, establish
that it describes the managed guest/host rather than a container projection, parse only recognised
bytes, and retain assessed source, read authority, scope and timestamp. Use the existing five
assessment outcomes exactly: `observed-enabled`, `observed-disabled`,
`unavailable-to-service-principal`, `unsupported-on-cell`, `not-collected-because-source-failed`.
These are evidence labels, **not wire enum members**. Absence alone proves neither disabled nor
unsupported, and only positive bounded evidence may yield an observed value. Nothing unavailable,
unsupported, malformed, uncollected or out of scope counts as a pass.

Start the assessment with guest UEFI `SecureBoot-*` readback and kernel lockdown's active mode
(`/sys/kernel/security/lockdown`); they measure different things. A non-UEFI guest is not UEFI
with Secure Boot off; absent/hidden securityfs is not unlocked. Assess active LSM composition
and the individual SELinux enforcement / AppArmor kernel surfaces separately, not as Gatekeeper.
Defer a root-encryption claim unless the non-root collector can show the effective root block
chain; defer a network-filter claim unless it can read the effective relevant ruleset in the correct
namespace. An installed utility, a running unit, a data volume, or an admin/SUDO-only read proves
none of these. No sudo, privilege addition, remediation or data from a real endpoint in this lane.
A follow-on assessment must also agree Linux OS version/build semantics and prove actual values fit
existing byte bounds (candidate inputs: distro `VERSION_ID` and exact kernel release, not fabricated
macOS build/serial equivalents). Re-use the cell specification's fixtures and failure cases; omit
any proposed member whose scope/value cannot be interpreted consistently across the matrix. A
reviewed successor freezes exact proven Linux field names, types, status/null semantics and limits
before any schema edit. The Linux facts and custody evidence gates are independent; both are needed
for the paired cut.

## 3. Planned offline mirror manifest

This is a protocol-owned proposal for control-plane #1079 (offline mirror manifest), separate
from coordinates, assignments and the embedded availability index. Customer-operated only, no
BrewMDM custody or serving of upstream bytes, no casks, sources, partial closure, repackaging or
re-signing. The customer holds licence obligations. The tool transfers an exact approved closure;
it does not resolve dependencies, use the endpoint's observations as inputs, or infer rights.

### Narrow proposed format

`urn:brewmdm:protocol:homebrew-offline-mirror-manifest:v1` at `protocolVersion: 1`, no `hashRevision`.
The root and every nested record are closed; all table members are required and non-null. A
`blobRef` is exactly `{sha256, byteLength}`: lower-case hexadecimal SHA-256 of the original raw
object and a positive bounded JSON integer byte count. A blob's only staging path is
`objects/<sha256>`; no path, URL, tenant credential, signing key, token or authority in the bundle.

| Member | Exact planned role |
| --- | --- |
| `schemaId`, `protocolVersion` | Exact literals above. Reject any other schema or version before reading object bodies. |
| `packageKind` | Constant `formula`. Mixed requests fail before any object download or publication. |
| `materialisationPlanId`, `materialisationPlanDigest` | Existing canonical plan UUID and plan digest encoding. Bind to the independently authorised destination plan, not an authority imported from removable media. |
| `apiSnapshot` | One `blobRef` for original upstream `formula.jws.json`. No parsed/re-encoded payload, unsigned substitute, or cask/tap snapshot. |
| `cells` | Non-empty array of exact `{platform, architecture, bottleTag}` objects: closed platform `macos`, architecture `arm64` for the first supported bundle, exact Homebrew bottle tag from the approved plan and signed snapshot. A tag names the actual bottle/OS cell; architecture alone is not compatibility. No Linux, Intel or inferred fallback cell in v1. |
| `rootFormulae`, `formulae` | Non-empty array of approved root names, plus non-empty array of exact `{name, version, declaredLicence, runtimeDependencies, bottles}` records. `name` is the exact canonical upstream core formula name (no alias/tap lookup); `version` is the exact upstream package version including formula revision where present. `declaredLicence` is the non-empty exact upstream licence expression, not a rights verdict. `runtimeDependencies` lists canonical direct runtime formula names as proved by the snapshot for every declared cell. Refuse platform-dependent graphs not truthfully represented by this common closure. Every formula must be reachable from a root; missing, cyclic, duplicate, extra, unlicensed (no declaration), source-only and unresolved entries are refused. |
| `formulae[].bottles` | Exactly one record per declared cell, with `{bottleTag, materialisationJobId, materialisationJobDigest, ociManifest, ociConfig, bottleBlob}`. The job UUID/digest use the current encoding and bind assignment/plan/formula/tag/artefact. The three distinct roles are `blobRef`s: the digest-addressed per-bottle OCI image manifest authenticated by the signed API, its OCI config, and its one bottle layer, also authenticated by the signed API checksum. Validate manifest/config/layer media types and descriptor digests and sizes, and verify exact formula/version/tag match. Cannot use a mutable tag, unauthenticated OCI index, external descriptor URL, or a manifest with additional layers. If the pinned client and signed fixture cannot prove this shape, hold this profile; do not approximate with the old per-object tool. |

`manifest.json` is UTF-8 RFC 8785 canonical JSON with positive safe-integer byte counts, no BOM
or trailing LF, exact case and no Unicode normalisation or implicit array sorting by the reader.
Sort cells by bottle tag, formulae by name, each bottle list by tag, each root/dependency list by
name (ascending UTF-8 byte order; names/tags are canonical bounded ASCII). These keys are unique
in their respective arrays. Manifest bytes must already be canonical. `manifest.sha256` is the
lower-case hex SHA-256 of those exact bytes followed by a single LF; it is not part of the digest
input and is not a signature. Require the digest accepted through a separate destination-approved
record as well as the bundle's checksum; a self-consistent replaced bundle is not trusted.
Object references sharing a digest may reuse identical content in the same role at the same length;
conflicting role/length or unreferenced file is a refusal. Object count and total object bytes
count each distinct digest once; ingress, member counts and node budgets still bound repetitions.

All numeric constraints for the new format live in the prospective
`schema/homebrew-offline-mirror-manifest-limits.v1.json` (use the `*-limits.v1.json` convention).
Required bounds: manifest ingress bytes, nesting depth, aggregate JSON nodes, cells, roots,
formulae, dependencies per formula, object count, formula/version/tag/licence byte lengths,
per-role object bytes and total object bytes. Enforce before parse/allocation or while streaming as
appropriate, reject overflow and never truncate. Values for the new sizing profile are held for
representative fixture sizes and independent review; no accepting decoder or default timeout/size
policy until then. Customer transport/staging policy may impose tighter bounds, never relax them.

### Import and admission

1. Validate format/version/client capability and size limits in private customer staging, using
   a directory with known files only. Reject symlinks, non-regular files, unexpected links and paths;
   hash exact bytes of the opened objects. Verify canonical manifest and both digest references;
   match the authorised destination plan and exact cell/tag set, not a platform default.
2. Stream-check every referenced object against its digest, length and aggregate budgets; reject
   extra/missing objects. Authenticate the original API JWS with separately pinned upstream trust,
   algorithm and key selection for the reviewed client; never trust a bundle-provided key, cached
   decoded JSON or live fetch. Compare the *verified* payload to the plan, licence expressions,
   dependency closure, platform cells, manifest and bottle digests, then check the OCI descriptor
   graph and served coordinates. No release if evidence of freshness/approved snapshot, closure or
   expected media types is missing. Upstream JWS and checksums are not Homebrew install attestations.
3. Stage the whole verified generation behind an isolated serve boundary and read it back through
   the real customer HTTPS/OCI path. Expose it atomically only after every check passes, never as
   sequential visible per-object links. Any `incomplete`, `altered`, `wrong-platform` or
   `unsupported-client` refusal leaves the active generation and admission state unchanged. A crash
   must leave no admissible partial closure; retain the previous generation until safe to collect.
4. Bind verified import evidence to the same approved assignment/revision/digest, plan, job,
   formula/tag, digest and exact mirror URL checked by `FindMaterialisation` and the existing
   authenticated admission service. Re-check served bytes and current receipt/lease/credential
   conditions through that authority, or hold admission if no reviewed way to satisfy them exists.
   An import cannot mint a materialiser credential, online receipt, lease, validity window or
   endpoint entitlement. A bundle digest alone is never an admission branch. Admission still
   checks current operation, target, delivery attempt, offer digest and device authority, and denies
   on inability to prove origin containment or bottle-only execution. Pin content by active/assigned
   snapshot, in-flight operations and the policy-owned rollback window; pin changes and collection
   must be ordered so nothing referenced disappears between admission and use. No new retention
   numbers here.

**Review holds.** Confirm protocol ownership and that the control plane authors the authorised
closure/plan (recommended); the current per-bottle job model is not that closure. Validate with
retained non-private fixtures from the supported Homebrew client that the API JWS binds the exact
cell/version, dependency, licence, manifest and blob references, and that a digest-only OCI
publication works without fallback. Current Homebrew code can also address an OCI index or a
mutable manifest tag; that is outside this profile. The current materialiser does per-object
publication; review atomic serving, authenticated receipt/lease equivalence with an isolated control
plane, current trust/freshness, and the lower bounds for sizing before accepting this section as
cut-ready. If there is no faithful mapping, keep export/import/admission off. The control plane
still needs its own design page for its publication and persistence boundary, citing the reviewed
protocol revision, not a second copy of the format.

## 4. Planned Homebrew attestation configuration

Use a parallel `urn:brewmdm:protocol:brew-configuration:v2` with
`hashRevision: brewmdm.brew-configuration/v2`, not an expansion of the closed v1 enum. Preserve
`revision`, `issuedAt`, `settings`, existing entry type and name uniqueness, and canonicalisation
and digest algorithm. Add only the exact boolean name `HOMEBREW_VERIFY_ATTESTATIONS`; old decoders
must refuse the new revision, never accept a partial document. No aliases, inverse
`HOMEBREW_NO_VERIFY_ATTESTATIONS`, build-provenance report, new capabilities to execute commands,
credentials, second configuration channel or per-install policy. Use a distinct v2 limits profile
(`schema/brew-configuration-v2-limits.v1.json`); leave `schema/brew-configuration-limits.v1.json`
unchanged. `maximumSettingRecords` matches the respective closed vocabulary cardinality. Prove max and max-plus-one and retain the other ingress bounds if
the entire extended set fits. No rewriting old persisted documents/digests or signed bytes.

- **True** requests an opt-in in a supported managed Homebrew child: set exactly `1`.
- **False** explicitly requests no managed opt-in: remove the variable. Do **not** emit `0` or
  `false`, both non-empty values and therefore enabled by the actual Homebrew presence check.
  It is not an instruction to disable upstream default verification or user-managed policy.
- **Absent** means no managed setting. Revert to the fresh sanitised runner baseline; never inherit
  a previously configured variable. Preserve all unrelated existing environment/safety settings.

Opt-in is config telemetry, not measurement. The console distinguishes intended true/false/absent
from effective reported true/false/absent and from no effective report; stale/revision-mismatched
reports do not indicate convergence. Label it **configured**, not verified, covered or compliant.
An acknowledgement proves receipt, not effective configuration. Effective reports describe the
accepted local configuration document, not subprocess state, prerequisites or run history.

**Review holds.** The issue asks for a signed configuration path. Current control-plane
`internal/httpapi/agent_brew_configuration_routes.go` serves a strict configuration document over
an authenticated session and checks an acknowledgement digest; that is not an object signature.
The Swift fetcher validates transport headers and the synchroniser persists before acknowledgement,
not signature verification. Do not enable this trust-affecting setting on that unsigned baseline
as if it fulfilled the issue. Require independently reviewed authenticity, replay handling and
capability selection in the existing configuration mechanism first. Only opted-in supported
endpoints may be targeted; unknown clients keep their existing path, not a silently downconverted
intended set. Upstream can read `brew.env`, gives the inverse variable precedence, may install or
update `gh`, and can reach online verification. A process-scoped environment setting does not
prove the check ran even on a compatible Homebrew build. Confirm the supported build and bound
the real child/prerequisite/egress path before activation. If those checks cannot be made, do not
activate or claim effective; never project the opt-in into an offline mirror operation unless a
separately reviewed containment proof preserves its no-public-egress and no-fallback contract.

Source anchors for both Homebrew plans: upstream [`api.rb`](https://github.com/Homebrew/brew/blob/92a04e281172a19ed0ff9a2a1855ffe649ee57cb/Library/Homebrew/api.rb)
verifies `formula.jws.json` signatures over the original payload; [`bottle.rb`](https://github.com/Homebrew/brew/blob/92a04e281172a19ed0ff9a2a1855ffe649ee57cb/Library/Homebrew/bottle.rb)
selects OCI access; [`env_config.rb`](https://github.com/Homebrew/brew/blob/92a04e281172a19ed0ff9a2a1855ffe649ee57cb/Library/Homebrew/env_config.rb)
and [`attestation.rb`](https://github.com/Homebrew/brew/blob/92a04e281172a19ed0ff9a2a1855ffe649ee57cb/Library/Homebrew/attestation.rb)
establish presence semantics and the `gh` dependency. These are source observations, not proof
of installed client behaviour or of the signed fixture shape on the supported slice.

## 5. Read proof and hand-off order

| Repository | Future proof at the real consumer boundary (repin/build alone is compilation) |
| --- | --- |
| Protocol Go, Swift, TypeScript | All three strict raw-byte decoders reject wrong/missing revision, defaults, crossed branch/OS, unknown member, duplicate key and over-bound input. Preserve historical digests. Compare new canonical bytes, digests and genuine fixture signatures across languages; mutate platform, prefix, custody and version one at a time and refuse each. Mirror tests make a missing member/role, wrong cell/descriptor/length and stale digest fail. Configuration tests distinguish a real boolean from `0`, `"false"` and an unknown name. Exercise effective limits from their owning profiles, not only JSON Schema. |
| Control plane | Drive claim to completion via the real routes and database: one successful exact replay and one mismatch at each binding boundary, Linux refusal before allocation, no manufactured backfill. Exercise `devicefactsrecord` revision dispatch, `devicefacts` insert/replay/read, API/OpenAPI, `mdm/deviceread` privacy/profile projection and fleet detail/list; match authenticated endpoint platform. Have groups, owner reads, exports and external metadata matching preserve legitimate common facts across both platforms without deriving authority or compliance (and prove Linux never renders macOS-only rows or exports them as false). For mirror, prove export/import with local fixture HTTPS/OCI, no visible partial generation, verified receipt retention and denial of a stale assignment/attempt via `internal/mirrormaterialization`. For configuration, prove real owner create/delivery/ack/effective and OpenAPI/console states, with old/unknown client and invalid report refusals. |
| macOS agent | Exercise actual key backing through interactive enrolment and signed binding readback, comparing receipt and later session; prove no helper surface change. Emit and strict-decode v3 via the production collector and report client, preserving macOS nulls, grants, profiles and prefix observations. Mirror is a revalidation unless its endpoint admission cutoff changes: prove existing assignment, independent egress boundary and no-fallback refusal remain intact; a tool-side decoder alone proves nothing on the agent. For config, use signed/verified fixture delivery (after the trust gate), local restart/readback and the real child environment with a capture executable: true maps to `1`, false/unset do not leak it, invalid revisions do not apply or acknowledge, and offline mirror never gains public egress. No test claim of an attested install. |
| Agent core | No enrolment, security-facts producer, offline importer or configuration consumer in these targets. Prove unchanged inventory semantics through the shared inventory source/decoder fixtures and verify `compiledProtocolRevision` readback equals the dependency, not only successful compilation. |
| Linux agent | For this slice only revalidate offline observe on amd64 and arm64, fixture snapshot and pin equality in offline roots mode. No Linux enrolment, facts, mirror importer or configuration read is claimed. On a separately approved Linux cut, require the eight-cell service-principal proofs, the shipping Linux report path and refusal cases, then decoded and persisted results at the control plane. |

Root obtains fresh independent design/security review before releasing any held section. After the
missing evidence, freeze only the approved contract, then schemas and limit profiles, generated
Go/Swift/TypeScript, strict decoders, canonical/signature and refusal vectors, package exports,
`just release-prepare`, and protocol CI for that exact immutable commit. Repin control plane
(`go.mod`, `go.sum` and every CI SHA) separately; repin core and read back its embedded SHA, then
root may tag that validated core and both agents repin to it and the identical direct protocol SHA.
Count actual hidden-file SHA occurrences, excluding historical citations, and verify old live pins
are gone. Run the consumer proofs after their respective repins; do not describe a design freeze,
compile-only repin, archive reconstruction, or an offline CLI run as approval to enrol, deploy,
activate a trust setting or publish a release.
