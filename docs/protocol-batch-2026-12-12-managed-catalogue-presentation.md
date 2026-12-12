# Managed Mac catalogue v2: item presentation and category filter

This cut lets the native Software > Catalogue show each offered item's description, category and icon, and lets the Mac ask for one category. It adds the schema `schema/managed-catalogue.v2.schema.json` with ID `urn:brewmdm:protocol:managed-catalogue:v2`. The [v1 contract](protocol-batch-2026-12-06-managed-catalogue.md) still describes everything this page does not change.

## Why a new schema ID

Every v1 record is closed to unknown members, and a strict v1 reader must refuse a member its schema does not declare. Adding members to v1 would change what v1 accepts, which the [compatibility policy](compatibility.md) forbids under an existing ID. The v1 schema, its vectors and its generated models stay byte-for-byte unchanged.

## Records

Only the query records move to v2. The selection records do not change: `selectionRequest` and `selectionResult` stay in managed-catalogue v1 with `schemaVersion: 1`.

- `POST /agent/v1/catalogue/managed-items/query` takes `queryRequest` with `schemaVersion: 2`. It keeps every v1 member and adds optional `category`.
- The answer to a `schemaVersion: 2` query is a v2 `queryResponse` with `schemaVersion: 2`. Its `items` are v2 items. A server never answers a v1 query with a v2 page and never puts a v2 member in a v1 page.
- A v2 `item` keeps every v1 item member with the same meaning, including the nullable v1 `request` summary. It adds three optional members: `description`, `category` and `iconPng`.

The route, the `Idempotency-Key` rule, ordering, paging and the data-free 400 are unchanged.

## Presentation members

Each presentation member is optional. Absence means the administrator set no value. A present member is never null and never empty. Presentation is display data only: it grants no install, offer or request authority, and a reader must not use it to identify an item.

| Member | Contents |
| --- | --- |
| `description` | Plain text. Line feeds may separate lines. No other control character, C0 or C1, and no DEL. No leading or trailing white space. |
| `category` | One line of plain text. No control character and no DEL. No leading or trailing white space. |
| `iconPng` | Standard padded base64 of a PNG file. Canonical: no line breaks, no URL-safe alphabet, no `data:` prefix and zero padding bits. The decoded bytes start with the PNG signature, and the image header's width and height are each at least 1. |

White space here means the Unicode White_Space characters. With controls already excluded, that is U+0020, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and U+3000. The schema patterns enforce the character rules. They do not enforce byte lengths, decoded icon size or pixel dimensions.

## Category filter

`category` in a v2 query selects the items whose `category` equals it exactly, compared by Unicode code point. There is no case folding or normalisation. Omitting it browses every category. A query category follows the item `category` rules, so an empty, blank, null or untrimmed value is invalid, not a browse. When `search` and `category` are both present, an item must match both. A category that matches nothing returns an empty page, not an error.

A v2 cursor is scoped to everything a v1 cursor is scoped to, plus the query category and the schema version. A cursor from a query with a different category, or from a v1 query, gets the same data-free 400 as any invalid cursor.

## Bounds

`schema/catalogue-limits.v1.json` stays the only numeric source. This cut adds five keys. The first four equal the control plane's stored presentation bounds, so every stored value fits the wire.

| Key | Value | Bounds |
| --- | --- | --- |
| `managedDescriptionUtf8BytesMaximum` | 1024 | `description` UTF-8 bytes |
| `managedCategoryUtf8BytesMaximum` | 96 | item and query `category` UTF-8 bytes |
| `managedIconPngBytesMaximum` | 32768 | decoded `iconPng` bytes |
| `managedIconDimensionPixelsMaximum` | 128 | `iconPng` width and height, each |
| `managedPageV2ResponseBytesMaximum` | 4194304 | raw v2 query response bytes before decoding |

Count bytes, not characters. Check the decoded icon size, not the base64 length: 32769 bytes encode to the same 43692 base64 characters as 32768 bytes. A reader may reject an over-long base64 string before decoding it.

The v1 page bound, `managedPageResponseBytesMaximum`, still applies to v1 pages. A full v2 page with every member at its limit and Go's six-byte escapes encodes to 4011662 bytes, which is over the v1 bound and under the v2 one. Page length, search, cursor, display name, target version and rejection reason bounds are unchanged.

## Vectors

`vectors/managed-catalogue-v2.json` holds a v2 query and a v2 page, whose two items have every presentation member and none. Its `cases` list each accepted and refused query or item. A refused case names what refuses it: `schema` for the structural schema, `limits` for a bound in the limits file, or `content` for an icon that is not a PNG. The limits cases sit on each bound and one past it, in UTF-8 bytes, decoded icon bytes and pixels. The conformance test checks every case against the schema and against the limits file's values.

## Revision and rollout

The generated Go, Swift and TypeScript models for v2 are transport models, as in v1. They are not strict decoders. The serving and receiving code must enforce the bounds, the PNG checks and strict decoding before it ships.

- Control plane: in scope after it repins. It must answer v2 queries with v2 pages from its stored presentation, apply the category filter and cursor scope, and prove a full page fits `managedPageV2ResponseBytesMaximum`.
- macOS agent: in scope when the native catalogue adopts v2. It must send `schemaVersion: 2`, strictly decode v2 pages and show presentation only after it passes these checks.
- Agent core and Linux: unaffected. They do not use these Mac-only records.

This cut adds no route, no category list, no icon download path and no install, privilege or patching path.
