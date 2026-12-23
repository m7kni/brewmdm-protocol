---
kind: reference
reader: integrator
---

# Policy application acknowledgement v1

Status: frozen on 2026-08-12.

This document is normative. It fixes the meaning of the policy application acknowledgement before
either consumer implements it. The acknowledgement is general policy protocol; it is not tied to a
particular policy authoring format.

## Purpose and boundary

An authenticated endpoint uses a policy application acknowledgement to report what it actually did
with one effective policy revision. Server delivery and endpoint application remain separate facts.
The first-delivery record held by the control plane is not replaced or inferred from this record.

The authenticated endpoint identity is the subject of the acknowledgement. An endpoint cannot name,
and therefore cannot acknowledge for, another endpoint. The control plane binds the record to the
authenticated endpoint and records its own receipt time as persistence metadata; server receipt time
is not supplied by the endpoint and is not a wire field.

## Record

`urn:brewmdm:protocol:policy-application-acknowledgement:v1` is a closed JSON object containing:

- `schemaId`: the schema identifier above.
- `protocolVersion`: integer `1`, encoded as a canonical unsigned decimal JSON token.
- `acknowledgementId`: a lowercase UUID generated once for the reported result. Retries reuse it, so
  best-effort delivery is idempotent.
- `effectiveRevision`: the effective revision from the selected signed policy bundle, encoded as a
  canonical unsigned decimal JSON token. A baseline
  revision is deliberately insufficient because scoped selection can produce distinct effective
  revisions from the same baseline.
- `outcome`: exactly one terminal result: `applied`, `refused`, or `failed`.
- `reason`: absent for `applied`; required and non-empty for `refused` and `failed`. It records the
  endpoint's reason without changing the outcome vocabulary. Its UTF-8 bound comes only from
  `schema/policy-application-acknowledgement-limits.v1.json`.
- `occurredAt`: an RFC 3339 timestamp from the endpoint's clock for when that outcome occurred. The
  control plane preserves it alongside its independent receipt timestamp so clock skew stays visible.

A canonical unsigned decimal JSON token is `0` or a non-zero digit followed only by decimal digits.
Negative, fractional, exponent, and leading-zero spellings are not accepted, even when a generic JSON
parser could coerce them to an integral value.

`refused` means the endpoint deliberately declined the revision under a local safety or policy
boundary. `failed` means it attempted the application and could not complete it. `applied` means the
endpoint completed application of that effective revision.

## Absence, repetition, and ordering

`unknown` is not a wire outcome. It is the consumer projection for an endpoint/effective-revision
pair for which the control plane holds no valid acknowledgement. Absence must never project as
`failed`.

Delivery is best-effort and never gates policy application. The endpoint persists a pending record
and retries the same `acknowledgementId` after transport failure. Receipt of the same identifier and
same content is idempotent. Reuse of an identifier with different content is refused and audited.

Acknowledgements form history rather than overwriting delivery history. A valid acknowledgement is
accepted only when the control plane previously delivered that effective revision to the
authenticated endpoint. A record for an undelivered revision is refused and audited.

## Consumer dispositions

- Go/control-plane: decode the closed record, bind it to authenticated endpoint identity, enforce
  delivered-revision provenance and idempotency, persist endpoint occurrence and server receipt
  times, and project `applied`, `refused`, `failed`, or absence as `unknown`.
- Swift/macOS-agent: create the record at the actual application/refusal/failure boundary, persist it
  before best-effort transmission, and retry without blocking application.
- TypeScript: expose the strict protocol type and decoder. The control-plane console may consume a
  server projection, but it does not infer acknowledgement from delivery or inventory.

Existing effective-policy, operation, containment, inventory, and first-delivery terms are
unchanged. In particular, inventory arrival is never evidence of a policy outcome.
