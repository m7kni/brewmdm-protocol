# Protocol batch - definition file readings, 2026-12-22

A patcher that uses reviewed definition files is only as good as the files on the Mac. An acknowledged command, a package receipt and an applied profile do not show that those files are in place. This batch lets the authenticated Mac reporting path say which reviewed files it found, with the size and SHA-256 digest of each. It adds no command, permission, signing material, installer or inventory field.

## Records

`schema/definition-files.v1.schema.json` defines two closed records. The `schemaId` selects the record, and an ingress that expects one must refuse the other.

- `urn:brewmdm:protocol:definition-file-scope-page:v1` goes from the server to the Mac. Each scope names one sent attempt, a fixed root and the reviewed locations below it. Its `kind` is always `definition-files`.
- `urn:brewmdm:protocol:definition-file-receipt:v1` goes from the Mac to the server. It echoes the scope and attempt and lists the files found.

These are new schema identifiers. The app observation receipts v1 contract is immutable and closed, and it deliberately carries no path. Nothing in it changes.

The scope page is also separate from the app reporting scope page that consumers already exchange. A released Mac agent refuses that whole page when it meets a kind it does not know, so adding this kind there would stop its other reports. Serve this page at its own route. An agent that does not know the route never asks for it, and an agent that asks an older server gets the ordinary missing-route response.

## Scope page

- `scopes` is in strictly ascending `itemId` order, so an item appears once. A `scopeId` also appears once.
- `nextAfter` is null on the last page. Otherwise it is the item cursor for the next page and is not before the last item on this one. A page can be empty and still have a cursor.
- `root` is an absolute directory path that ends in a slash. `paths` is a non-empty list of locations relative to it, in strictly ascending ASCII byte order.
- Path segments use only ASCII letters, digits, space, full stop, underscore, plus and hyphen. An empty segment, `.` and `..` are refused. No other spelling is repaired.
- `issuedAt` is when the scope was issued, in UTC Unix seconds.

A scope is not a credential, command or approval. The server resolves it again for the authenticated Mac when a receipt arrives. A later send, a new pairing, a replaced publication or withdrawn consent ends it.

The page must not turn the reader into a general file digest service. The Mac agent keeps its own fixed root and its own rule for the locations it may read. It refuses a scope that names anything else, even when the page is valid.

## Receipt

- `scopeId` and `attemptId` echo the scope.
- `observedAt` is the second in which the reading began, not the send time. A retry keeps it.
- `files` is in strictly ascending ASCII byte order of `path`, and every path comes from the scope. Each entry has exactly `path`, `size` in bytes and `sha256` in lowercase hexadecimal.

A location is left out when no regular file within the size bound is there. That covers an absent file, a link, a directory and an oversized file. An empty list is a valid reading that found none of them. The receipt has no owner, group, mode, content, label or installed version. A reader that did not measure something cannot claim it.

Leaving a file out is a finding. A failed reading is not. If a location cannot be examined, or a file changes while it is read, the producer sends no receipt and tries again later. It must not send a shorter list instead.

The receipt covers only the named locations. It does not show that nothing else is in the directory, that a title is installed or that an update may run. The server compares it with the reviewed files and decides what it shows.

## Time

Wire times are whole seconds, while the server records the send more finely. A reading begun in the second of the send could appear to precede it. The producer therefore starts a reading only when its clock is in a later second than `issuedAt`. The receiver applies its own clock, the existing future-skew limit and the scope at admission.

## Bounds

`schema/definition-files-limits.v1.json` owns the new values. The receipt body reuses `authenticationIngressBytes`, and both records reuse `nestingDepth`, `aggregateJsonNodes` and `maximumUnixSeconds`, from `schema/device-authentication-limits.v2.json`. The scope page has its own `scopePageBytes`, because a full page does not fit the smaller request bound. The path grammar needs no JSON escape, so the largest valid record in compact form always fits its byte bound. The language tests check this.

The JSON Schema checks structure. The strict decoders in Go, Swift and TypeScript apply the bounds, order and cursor rules. They refuse a byte order mark, invalid UTF-8, unpaired surrogates, duplicate decoded member names, trailing JSON and noncanonical integers.

## Consequences

This is additive. No existing record, signed bytes, digest or hash revision changes. All three languages use `vectors/definition-files-v1.json`.

| Consumer | Disposition |
| --- | --- |
| Control plane | Adopts. Serve the page, admit the receipt and show the evidence. |
| macOS agent | Adopts. Read the named files and send the receipt. |
| Agent core, Linux agent, iOS app | No change. They neither produce nor read these records. |

A regeneration or repin alone does not show that a consumer serves or produces them.
