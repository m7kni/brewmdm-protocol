---
kind: reference
reader: integrator
---

# Managed Mac catalogue v3: licensed App Store items

This cut lets the native Software > Catalogue show App Store apps that an administrator has made optional for this Mac under an organisation licence, and lets a local user ask for one. It adds the schema `schema/managed-catalogue.v3.schema.json` with ID `urn:brewmdm:protocol:managed-catalogue:v3`. The [v1](protocol-batch-2026-12-06-managed-catalogue.md) and [v2](protocol-batch-2026-12-12-managed-catalogue-presentation.md) contracts still describe everything this page does not change.

## Why a new schema ID

A strict v1 or v2 reader must refuse a member or source it does not know, so a store item cannot appear in an existing page. The v1 and v2 schemas, vectors and generated models stay byte-for-byte unchanged. A Mac agent that sends v1 or v2 queries receives the same pages as before and never sees a store item.

## Records

- `POST /agent/v1/catalogue/managed-items/query` takes `queryRequest` with `schemaVersion: 3`. Its members and rules are those of v2.
- The answer is a v3 `queryResponse`. `items` holds v2 signed-package items, unchanged. `storeItems` holds licensed store items. Both arrays are always present, even when empty.
- `POST /agent/v1/catalogue/managed-items/requests` takes `storeSelectionRequest` with `schemaVersion: 3` and `source: licensed-store`, and answers with `storeSelectionResult`. The `Idempotency-Key` header, the 201 and 200 statuses and the data-free 400 are those of v1.
- A signed-package selection still uses the v1 `selectionRequest` and `selectionResult` with `schemaVersion: 1`, whichever query version listed the item. A server must refuse `licensed-store` in a v1 record and `signed-package` in a v3 one.

A `storeItem` has `itemId`, `displayName`, `offerId`, `appStoreId`, `requestAvailable` and a nullable `request`. It may have the v2 presentation members `description`, `category` and `iconPng`, with the v2 rules. It has no revision, target version or approval: the App Store supplies the current version, and making the app optional is the administrator's approval.

`itemId` is the server's opaque identifier of one licensed asset in one location. `offerId` names the assignment that offers it. `appStoreId` is Apple's numeric identifier as a decimal string, for display and support only. A selection names the item and the offer, and the server must refuse it when that offer no longer covers the Mac. It must not silently substitute another offer.

## Request states

| State | Meaning |
| --- | --- |
| `awaiting-licence` | The server accepted the request. No licence is confirmed for this Mac yet. |
| `on-hold` | Delivery cannot start now. `reason` says why, for example that another tool updates this app on the Mac. |
| `queued` | The install is prepared or sent. The Mac has not accepted it. |
| `awaiting-confirmation` | The Mac accepted the install. No current evidence shows the app yet. |
| `confirmed` | Current evidence from this Mac shows the install made for this request. |
| `failed` | The request ended without an install. `reason` says why. |

`reason` is required for `on-hold` and `failed`, and nullable otherwise. It follows the v1 reason rules. A request summary must never report `confirmed` because an app with the same title, bundle or App Store identifier is present: only evidence of the install made for that request counts.

## Paging

A page merges the two arrays into one run in ascending `itemId` order. An `itemId` appears in one array only. `managedPageSizeMaximum` bounds the two arrays together. The cursor names the last item of the merged run and keeps its v2 scope, including the schema version, so a v1 or v2 cursor is invalid in a v3 query. `search` and `category` apply to both kinds of item.

## Bounds

`schema/catalogue-limits.v1.json` stays the only numeric source. This cut adds two keys.

| Key | Value | Bounds |
| --- | --- | --- |
| `managedAppStoreIdUtf8BytesMaximum` | 20 | `appStoreId` UTF-8 bytes |
| `managedPageV3ResponseBytesMaximum` | 4194304 | raw v3 query response bytes before decoding |

A store item is smaller than a signed-package item at every bound, so a full page of packages is the largest v3 page. The conformance test measures both.

## Vectors

`vectors/managed-catalogue-v3.json` holds one record of each kind. Its `items` equal the v2 vector's. Its `cases` list accepted and refused store records, and name whether the `schema` or a bound in the `limits` file refuses each one. Go and Swift round-trip the records through their generated models, and TypeScript checks a store item and a selection against its types.

## Revision and rollout

The generated models are transport models, as in v1 and v2. They are not strict decoders.

- Control plane: in scope after it repins. It must keep answering v1 and v2 queries with their own pages, answer v3 queries with both kinds of item, and enforce these bounds. It ships first.
- macOS agent: in scope when the native catalogue adopts v3. A server that does not know v3 answers the first v3 query with the data-free 400. The agent may then browse again with v2.
- Agent core and Linux: unaffected. They do not use these Mac-only records.

This cut adds no route, install path, privilege or patching path.
