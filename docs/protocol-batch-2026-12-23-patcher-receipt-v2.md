---
kind: reference
reader: integrator
---

# Patcher progress receipt v2: the installed app's signing team

A third-party patcher refuses to update an app when another team signed the installed copy than its definition expects. It then reports no pending update and no failure, so a [v1 receipt](protocol-batch-2026-12-03-app-observation-receipts.md) can only say `unknown`. This cut lets the receipt say who signed the installed app. Everything in the v1 contract that this page does not change still applies.

## Record

`schema/app-observation-receipts.v2.schema.json` has ID `urn:brewmdm:protocol:app-observation-receipts:v2` and defines one receipt. It has the v1 patcher members with their v1 rules, with three differences.

- `schemaId` is `urn:brewmdm:protocol:patcher-progress-receipt:v2`.
- `protocolVersion` is 2.
- `installedSignature` is required. It is one closed object:

| `result` | Other member | Meaning |
| --- | --- | --- |
| `signed` | `teamIdentifier` | The code signature of the installed app names this team. |
| `unsigned` | none | The installed app has no signature, or one that names no team, such as an ad hoc signature. |
| `unreadable` | none | The producer has no single answer: the app was not found, its signature could not be read, or two installed copies differ. |

`installedSignature` is separate from `evidence`, because the team is most useful when the progress is `unknown`. The pending-app receipt does not change and has no v2.

## Rules

- The producer must read only the app with the scoped `bundleIdentifier`, in the same bounded pass as the evidence. `sampledAt` is the time of the reading, so the receiver's age rules apply to it.
- The producer must send the team as read. It must not compare it with an expected team, or read it from a patcher's log.
- The producer must not send `unsigned` when it could not read the signature.
- The receiver must compare the team with the team that the reviewed definition expects of the app, not with the team that signed its installer package.
- A missing, old or `unreadable` reading is not evidence of another publisher. Neither is a v1 receipt.
- The team is an observation by an authenticated device. It is not proof that the signature is valid, and it authorises nothing.

## Bounds

`schema/app-observation-receipts-limits.v1.json` gains `teamIdentifierAsciiBytes: 10`. A `teamIdentifier` has exactly that length and contains only `A` to `Z` and `0` to `9`. The Go, Swift and TypeScript decoders read the length from the limits file. The other bounds are those of v1.

## Vectors

`vectors/app-observation-receipts-v2.json` holds one receipt, the accepted changes to it and the refused ones. Each refused change names whether the `schema` or only the strict `decoder` refuses it. All three languages use the file, and check that neither version's decoder accepts the other's receipt.

## Revision and rollout

The v1 schema, vectors, decoders and bytes do not change.

1. Control plane: in scope after it repins. It must accept v1 and v2 on the same route and choose the decoder from `schemaId`. It ships first.
2. macOS agent: in scope. A server that does not know v2 answers with its data-free 400. The agent may then send the same sample as v1.
3. Agent core and Linux agent: unaffected. They do not send patcher receipts.
