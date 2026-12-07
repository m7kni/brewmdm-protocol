# Managed Mac catalogue v1

The native Software > Catalogue can browse signed packages an administrator has offered to this Mac and ask for the exact selection displayed. This is a request surface, not a grant to install anything. It changes neither Homebrew catalogue query and receipt records nor existing approval, delivery eligibility or request admission.

## Records

Select the definition in `schema/managed-catalogue.v1.schema.json` by route and direction. Every packet has `schemaVersion: 1` and is closed to unknown fields, including nested records.

- `POST /agent/v1/catalogue/managed-items/query` takes `queryRequest` with daemon-attested `localUser`, optional `search` and optional `cursor`. Omitted or blank search browses. Only omission of `cursor` starts at page one. An explicit empty or null cursor is invalid. Search, when supplied, is a string, not null.
- Its `queryResponse` always has an `items` array, even when empty, and `nextCursor`, which is null when there is no next page. Each row is a signed package with `itemId`, `displayName`, `offerId`, `revisionId`, `targetVersion`, `approval`, `requestAvailable` and a nullable `request`. There is no caller-selected page size or total count.
- `POST /agent/v1/catalogue/managed-items/requests` takes `selectionRequest`: the existing `source: signed-package`, `itemId`, `offerId`, `revisionId` and daemon-attested `localUser`. Keep the existing `Idempotency-Key` header, not a body field. The server still checks the exact selection and returns `selectionResult` with a non-null `request`: 201 on creation, 200 for a replay or an existing open request for that selection. It must not silently substitute a newer offer or revision.
- A `request` summary has `id`, `source`, `itemId`, `offerId`, `revisionId`, `targetVersion`, `requestedAt`, `state`, `stateAt` and nullable `reason`. It may describe an earlier selection for the same item. Times are UTC RFC 3339 strings. The state and reason carry the existing managed request meanings. Do not return local-user, owner, device, enrolment, delivery or operator-only correlation fields. Approval stays `required` or `not-required`; `requestAvailable` describes whether the exact selection can be requested, not whether delivery will occur.

## Bounds and continuation

`schema/catalogue-limits.v1.json` is the numeric source of truth. Its separate managed keys bound page length, search UTF-8 bytes, the exact cursor length in bytes, admitted display name and target version UTF-8 bytes, and the raw page response before decoding. Reuse its local-user integer limits and rejection-reason byte limit. As on the existing managed request path, a rejection reason is a non-empty, trimmed single line without ASCII controls or DEL. Count bytes, not characters. Binding models alone are not strict decoders.

Trim the query and match the title literally, case-insensitively. Return items in ascending UUID order, seeking after the last emitted item and applying normal eligible winner precedence on each page. A cursor is the unpadded base64url encoding of a version, last item UUID and MAC. Scope it to the resolved device and enrolment, daemon-attested local user and session, and trimmed query. Invalid and cross-scope cursors both return the same data-free 400; neither falls back to a fresh browse. Use existing in-process cursor scoping. Revisit it before serving across multiple processes if routing cannot maintain useful continuations.

## Revision and rollout

This adds an immutable protocol revision. The control plane and macOS agent must consume the same SHA before the native surface ships. The serving and receiving code must prove the maximum encoded page fits the frame and enforce limits and strict decoding before rollout. Agent core and Linux do not use these Mac-only packets; no existing record changes. The schema cut does not enable the native surface, add a privilege path, change install execution or add a Store or patching path.
