---
kind: reference
reader: integrator
---

# Managed Mac catalogue v4: install state

This cut lets the native Software > Catalogue say whether the Mac already has a listed package or App Store app, and at which version. It adds the schema `schema/managed-catalogue.v4.schema.json` with ID `urn:brewmdm:protocol:managed-catalogue:v4`. The [v1](protocol-batch-2026-12-06-managed-catalogue.md), [v2](protocol-batch-2026-12-12-managed-catalogue-presentation.md) and [v3](protocol-batch-2026-12-23-licensed-store-items.md) contracts still describe everything this page does not change.

## Why a new schema ID

A strict v3 reader must refuse a member it does not know, so the install state cannot appear in an existing page. The v1, v2 and v3 schemas, vectors and generated models stay byte-for-byte unchanged. A Mac agent that sends an older query receives the same page as before, and `requestAvailable` keeps its older meaning there.

## Records

- `POST /agent/v1/catalogue/managed-items/query` takes `queryRequest` with `schemaVersion: 4`. Its members and rules are those of v3.
- The answer is a v4 `queryResponse`. `items` and `storeItems` hold the v3 members, a required `installState` and an optional `installedVersion`.
- Selections do not change. A signed package still uses the v1 records and a licensed store item the v3 records, whichever query version listed the item.

## Install states

| State | Meaning | `installedVersion` | `requestAvailable` |
| --- | --- | --- | --- |
| `not-installed` | Fresh inventory proves that the Mac does not have the app. | absent | either |
| `up-to-date` | The Mac has the offered version or a newer one, or the App Store reports no update. | optional | `false` |
| `update-available` | The Mac has an older version, or one that may be older and is never newer, or the App Store reports an update. | optional | either |
| `installed` | The Mac has the app, but the server cannot place its version against the offered one. | optional | `false` |
| `unknown` | No fresh inventory answers the question. | absent | either |

The server alone decides the state, from the inventory it holds. A reader must not compare `installedVersion` with `targetVersion`, and must take `requestAvailable` as the only sign that a request can be made.

- A server must report `unknown`, never a remembered state, when inventory is missing, older than its freshness limit, from before the last delivery of the app ended, or unreadable for this app.
- A version that cannot be compared with the offered one gives `installed`, never `up-to-date` or `update-available`.
- `installedVersion` is for display. The server must leave it out when it does not know the version, or when the value is empty, longer than `managedTextUtf8BytesMaximum` or not valid UTF-8. The state still stands.

`installState` describes the app on the Mac. `request` describes one request. They can disagree, for example when a user removes an app after a confirmed request.

## Paging

Paging follows v3. The cursor keeps its scope, including the schema version, so a v3 cursor is invalid in a v4 query and a v4 cursor in a v3 one. An install state is read afresh for each page.

## Bounds

`schema/catalogue-limits.v1.json` stays the only numeric source. This cut adds one key.

| Key | Value | Bounds |
| --- | --- | --- |
| `managedPageV4ResponseBytesMaximum` | 4194304 | raw v4 query response bytes before decoding |

`installedVersion` uses the existing `managedTextUtf8BytesMaximum`. A full page of the largest v4 packages, with every byte escaped, fits the frame. The conformance test measures it.

## Vectors

`vectors/managed-catalogue-v4.json` holds a query, a page and a list of `cases`. The cases cover every state for both kinds of item, and name whether the `schema` or a bound in the `limits` file refuses each refused one. Go and Swift round-trip the records through their generated models, and TypeScript checks an item of each kind against its types.

## Revision and rollout

The generated models are transport models, as in the earlier versions. They are not strict decoders.

- Control plane: in scope after it repins. It must keep answering v1, v2 and v3 queries with their own pages. It must never answer a valid first v4 query with 400. It ships first.
- macOS agent: in scope when the native catalogue adopts v4. A server that does not know v4 answers the first v4 query with the data-free 400. The agent may then browse again with v3, and after a second 400 with v2. An older page has no install state, so the agent shows none.
- Agent core and Linux: unaffected. They do not use these Mac-only records.

This cut adds no route, install path, privilege or patching path.
