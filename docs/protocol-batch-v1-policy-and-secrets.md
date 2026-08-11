# Protocol batch v1: policy and endpoint secrets

Status: frozen 2026-08-11 for BrewMDM Wave 19. This document is the normative design input for the
schema and binding cut that follows it. It freezes four term families together: endpoint secret
delivery, licence admission evidence, tap admission, and centrally resolved diagnostics levels.

The batch is additive before v1. Both SHA-pinned consumers move to the resulting protocol revision in
lockstep. This cut defines records and policy terms only. It does not implement authoring, persistence,
targeting, delivery, evaluation, rendering, enforcement, or endpoint execution in either consumer.

## Reconciliations made before schema work

1. `agent-diagnostics-configuration.v1` already contains the required closed `levels`, `issuedAt`, and
   `expiresAt` shape. This batch does not invent a redundant central-level field. It freezes resolution
   precedence and replaces the older immediate-default-on-refresh-failure prose with the narrower rule
   below: a previously validated document remains effective until its absolute expiry.
2. Endpoint-secret delivery reuses the existing operation UUID, delivery-attempt UUID, offer-digest,
   safe-integer timestamp, strict-JSON transport, and operation-failure definitions. Its dedicated
   limits file owns only the three new exposure bounds. Reuse is by generated reference to the existing
   limits sources, never by a copied default.
3. `forbiddenPackages` is a payload-wide list of closed `{kind, identity}` references because formula
   and cask prohibitions share one policy term. Existing `formulae` and `casks` admission sections retain
   their meanings.
4. The candidate evidence record is a bounded flat closure. `closureComplete` makes truncation
   explicit; `direct` plus `closureDepth` distinguish admission from non-blocking closure reporting.

## 1. Endpoint secret delivery and receipt

### Authority and transport

This is the one shared mechanism for credentials used by managed Homebrew operations, including
private-tap, registry, and proxy credentials. The control plane encrypts authored values with its
existing database crypto machinery and delivers them over the existing authenticated agent channel.
No new key domain, OpenBao operation, policy-signing-root use, transport, process runner, privilege
path, Mach service, or command vocabulary is authorised.

Values are write-only after set or rotation. No API, console read, export, audit view, or protocol read
surface returns one. The operation-scoped delivery record is the only protocol record that carries a
value.

### Delivery record

`schema/endpoint-secret-delivery.v1.schema.json` contains the closed definition
`$defs.endpointSecretDelivery`, identified by
`urn:brewmdm:protocol:endpoint-secret-delivery:v1`. It requires exactly:

- `schemaId`, fixed to the delivery URN;
- `protocolVersion`, fixed to the version identified by that URN;
- `operationId`, `deliveryAttemptId`, and `offerDigest`, equal to the currently accepted offer;
- `deliveryId`, a fresh UUID for this delivery attempt; and
- `bindings`, a non-empty bounded array of closed environment-binding records.

Each binding requires exactly `secretId`, `revisionId`, `environmentVariableName`, and `wrappedValue`.
`secretId` is stable for the configured secret. `revisionId` is fresh on every set or rotation.
`environmentVariableName` matches `^[A-Za-z_][A-Za-z0-9_]*$`. `wrappedValue` is the exact non-empty
value injected into the child environment, measured as UTF-8 before JSON escaping, and cannot contain
a null character. Bindings are bytewise sorted by environment name and names are unique.

Resolution is all-or-nothing. Missing, deleted, or undecryptable required configuration refuses the
operation before launch. An operation with no applicable bindings carries no delivery record.

There is no path, filename, directory, file descriptor, command, argument, standard-input,
shell-profile, or configuration-file member. Unknown members are rejected. A filesystem location and
an `argv` use are therefore unrepresentable, not merely discouraged.

The endpoint keeps the delivery and values only in volatile operation memory, injects them only into
the managed child environment, and releases them on refusal or termination. Values never enter
`argv`, executable paths, flags, standard input, shell expansion, files, journals, caches, crash
reports, diagnostics, persisted parent state, or the interactive user's execution context.

### Rotation and receipt

A successful set or rotation atomically makes a fresh `revisionId` current. A delivery already
accepted remains fixed for its one operation; the next operation receives the current revision without
endpoint action. No value survives to a later operation.

The same schema file contains closed `$defs.endpointSecretReceipt`, identified by
`urn:brewmdm:protocol:endpoint-secret-receipt:v1`. It requires `schemaId`, `protocolVersion`, the copied
`operationId`, `deliveryAttemptId`, `offerDigest`, and `deliveryId`, a binding-metadata array containing
only `secretId`, `revisionId`, and `environmentVariableName`, plus `acceptedAt`. It acknowledges a fully
validated delivery staged in volatile memory before launch; it does not acknowledge execution.

The receipt contains no wrapped value, value-derived digest, redaction token, ciphertext, or other
secret material. An exact in-memory replay returns the original receipt without a second launch;
unequal reuse is refused. After teardown, the endpoint refuses the delivery ID rather than rebuilding
secret state from disk. Refusal uses the existing prelaunch `authoritative-state-unavailable` failure
path and adds no vocabulary.

### Output redaction

Before launch, the endpoint seeds a streaming exact-value redactor from every unwrapped value. Stdout
and stderr pass through it before the Wave 18 output-classification gateway, output summary, output
chunk, result manifest, managed-mutation capture, or any retained evidence. Matching spans arbitrary
read and chunk boundaries. Raw pre-redaction bytes are never logged, journaled, persisted, hashed into
evidence, or sent to the control plane.

The normative proof deliberately echoes the complete environment and proves synthetic sentinel values
are absent from captured output, summaries, chunks, result evidence, journals, logs, errors, audit
records, `argv`, and user-visible process listings. Vectors contain unmistakably synthetic markers,
never plausible credentials.

`schema/endpoint-secret-limits.v1.json` is the sole source for these new bounds:

| Key | Value | Reason |
|---|---:|---|
| `deliverySecretsMaximum` | 8 | Bounds operation exposure and streaming-redaction work while covering tap, registry, and proxy use. |
| `environmentVariableNameAsciiBytesMaximum` | 128 | Bounds decoder, audit, and child-environment allocation for portable names. |
| `wrappedValueUtf8BytesMaximum` | 4096 | Covers long tokens and compact key material within ordinary authenticated-message budgets. |

## 2. Licence policy and install-candidate evidence

### Effective-policy terms

`effective-policy.v2` payload gains optional `forbiddenLicences` and `forbiddenPackages` properties.
An absent or empty array adds no prohibition. Both arrays are duplicate-free and canonically ordered
before signing.

`forbiddenLicences` is an array of individual, case-sensitive SPDX licence identifiers. Entries are
not expressions and contain no `AND`, `OR`, or `WITH`. For an SPDX `WITH` expression, matching applies
to the licence operand, not the exception identifier.

`forbiddenPackages` is an array of closed objects containing exactly:

```json
{ "kind": "formula", "identity": "homebrew/core/example-formula" }
```

`kind` is the closed `formula | cask` vocabulary; `identity` uses the existing effective-policy
package-identity contract. The pair is the package key. These prohibitions are additional to, and do
not change, the existing formula and cask admission sections.

### Candidate evidence record

`schema/install-candidate-licence-evidence.v1.schema.json` contains closed
`$defs.installCandidateLicenceEvidence`, identified by
`urn:brewmdm:protocol:install-candidate-licence-evidence:v1`. The record requires exactly:

- `schemaId` and `protocolVersion`;
- `observationId`, a UUID unique to these observed bytes;
- `collectedAt`, the UTC metadata collection instant;
- `candidate`, a closed `{kind, identity}` package reference;
- `closureComplete`, declaring whether the entire closure fit the bounds; and
- `packages`, a unique bounded flat array of evidence entries.

Each entry contains closed `package`, `direct`, `closureDepth`, and `licenceExpression` members.
Exactly one entry equals `candidate`, is direct, and has the origin depth. Dependency entries are not
direct and have a greater shortest observed depth. Contradictory flags and depths are refused.
`licenceExpression` is the exact Homebrew metadata string, byte for byte, or null when unavailable. It
is never trimmed, case-folded, reordered, or normalised. The existing read-only metadata and dependency
boundary collects it; no privilege or command surface is added.

Every represented entry is evaluated. Only a finding on the direct entry blocks admission. Closure
findings are reported distinctly and do not block. Incomplete closure is a coverage gap, never silent
compliance.

For SPDX evaluation, `OR` is forbidden only when every available operand is forbidden. With
`GPL-3.0-only` forbidden, `Apache-2.0 OR GPL-3.0-only` admits the package. `AND` is forbidden when any
operand is forbidden, so `Apache-2.0 AND GPL-3.0-only` refuses it. Missing, unparseable, unsupported, or
unobserved evidence is unknown: visible as a coverage gap, never compliant, never a violation, and
never blocking. A direct forbidden-package match remains independently blocking.

Installed-fleet facts are not admission evidence and cannot supplement this record. Adding either
term reports existing violations but never automatically removes software. Remediation is an explicit
ordinary uninstall operation.

`schema/effective-policy-limits.v1.json` gains:

| Key | Value |
|---|---:|
| `forbiddenLicenceEntries` | 1024 |
| `forbiddenLicenceIdentifierUTF8Bytes` | 255 |
| `forbiddenPackageEntries` | 4096 |

`schema/install-candidate-licence-limits.v1.json` is the sole source for:

| Key | Value |
|---|---:|
| `outerIngressBytes` | 4194304 |
| `nestingDepth` | 12 |
| `aggregateJsonNodes` | 32768 |
| `packageEvidenceEntries` | 4096 |
| `packageIdentityUTF8Bytes` | 229 |
| `licenceExpressionUTF8Bytes` | 255 |
| `maximumReportedClosureDepth` | 64 |

The bounds accommodate a policy-sized flat closure and verbatim compound SPDX text while keeping
parsing, depth, and payload allocation finite.

## 3. Allowed-tap policy

`effective-policy.v2` payload gains optional `allowedTaps`, an array of canonical non-null identities
matching `^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}$`. Members are bytewise UTF-8 sorted and
duplicate-free. A local path, package identity, null, or value outside the grammar is invalid.

Absent or empty means unrestricted. A non-empty list is exhaustive: only an explicitly listed tap is
admitted, with no implicit allowance. The term is an additional condition, not a package allowlist.
Permitting one package never authorises its tap, and listing a tap never authorises every package from
it. Installed-fleet facts never add admission authority.

Inventory already records every package's tap, so a control-plane consumer can report deviations by
comparison. No new inventory, receipt, or deviation record is defined. Private-tap credentials use the
endpoint-secret mechanism in this batch and never a second path.

`schema/effective-policy-limits.v1.json` gains:

| Key | Value |
|---|---:|
| `allowedTapsEntries` | 4096 |
| `allowedTapUTF8Bytes` | 139 |

## 4. Centrally resolved diagnostics level

`agent-diagnostics-configuration.v1` remains the closed, unsigned, per-device result carried on the
existing authenticated poll. It grants no admission, execution, installation, or privilege. Its
required shape remains `schemaId`, `protocolVersion`, `levels`, `issuedAt`, and `expiresAt`.

`levels` remains a closed object requiring `daemon`, `containment`, and `rootHelper`, each one of the
closed ordered vocabulary `error | info | debug`. The control plane resolves per-device over per-group
over fleet-wide settings and sends only the result; the endpoint does not reimplement precedence.

Expiry is mandatory and structural. `expiresAt` is later than `issuedAt`, and their difference cannot
exceed `maximumRaisedLevelSeconds`. A previously validated and unexpired document remains effective
when the control plane is unreachable or refresh fails. At expiry, or with no validated live document,
the endpoint uses the source default `info`. It never extends expiry or retains a raise indefinitely.

The selected level changes record count only. It cannot remap severity, add fields, or introduce free
text, paths, origins, credentials, manifest material, or anything outside existing closed record
vocabularies.

`schema/agent-diagnostics-limits.v1.json` remains the sole source for:

| Key | Value |
|---|---:|
| `maximumRaisedLevelSeconds` | 86400 |
| `maximumDiagnosticsLevelVocabularyEntries` | 3 |

## 5. Generated bindings, vectors, and consumer dispositions

All schema cardinalities and generated Go, Swift, and TypeScript constants are mechanically checked
against their one limits-file key. Each family has a strict decoder negative observed before its
schema and bindings make the same case pass, plus a valid repository vector mirrored into the
TypeScript package.

The existing effective-policy vector remains cryptographically frozen; an unsigned policy-terms
family vector exercises the additive payload shape without pretending to have a valid signature.
Endpoint secret vectors use synthetic marker values. The endpoint-update signature vectors are not
touched.

For this wave, both consumers are deliberately non-consuming. Control-plane policy signing and
activation, macOS-agent offline policy decoding, diagnostics routes and decoding, and all unchanged
command/result/device families are re-validated and unaffected by the SHA repin. Endpoint-secret and
candidate-evidence records have no consumer until the overnight implementation run.

## 6. Deliberately not in this batch

This batch does not cut Brewfile input, automatic remediation orchestration, saved-command storage,
server-only programme features, signed SBOM attestation, already-frozen command analytics, companion
runtime enrichment, or operator-supplied script execution. It does not change command result,
operation result, custom attributes, dependency edges, device facts, or either frozen endpoint-update
signature vector.
