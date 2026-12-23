# Protocol batch - signed script work, 2026-12-22

A Mac's root script runner needs one signed answer to "which scripts may I run now?". Effective policy cannot carry it. Its signed fields use two-byte lengths, so a body of 64 KiB does not fit, and it reaches a daemon that must not hold root's instructions. This batch adds a separate document, the records the runner sends back, and the public key it checks the document with.

## Contract

| Record | Schema | Signed |
| --- | --- | --- |
| Script work | [`script-work.v1.schema.json`](../schema/script-work.v1.schema.json) | Yes, by the policy signing key |
| Run | [`script-work-run.v1.schema.json`](../schema/script-work-run.v1.schema.json) | No |
| Runner status | [`script-work-status.v1.schema.json`](../schema/script-work-status.v1.schema.json) | No |
| Policy root | [`policy-root.v1.schema.json`](../schema/policy-root.v1.schema.json) | No |

[`script-work-limits.v1.json`](../schema/script-work-limits.v1.json) is the only source of the numeric bounds. The schemas describe structure. Strict decoders also refuse duplicate, escaped or unknown member names, any integer that is not plainly spelled, unpaired surrogates and a leading byte order mark.

## Signature

The envelope holds the payload as unpadded base64url. The signature is a low-S P-256 signature in 64-byte form over these bytes, in order:

1. the domain `brewmdm-script-work-v1`, after its length;
2. the received payload bytes, after their length.

Each length is **four** bytes, big-endian. The two-byte frames that effective policy uses would refuse a payload above 65,535 bytes. The payload is not canonicalised. A reader checks the signature over the bytes it received, and only then parses them.

A reader decides in this order: the envelope, the signature, the payload, the server and key epoch, the Mac's own key, then the time. Each refusal has one code from a closed list, so every language gives the same reason for the same document. The reader must also refuse a document older than the newest it has accepted. That check needs the reader's own state, so no codec here does it. An accepted document comes back with `payloadSha256`, the unpadded base64url SHA-256 of the payload bytes that were signed. The reader compares it to tell a repeated document from a different one with the same `issuedAt`.

## Meaning

- A document replaces the one before it. A script that is not in the newest document may not start.
- A document lasts exactly 24 hours. A reader allows its own clock to be five minutes behind.
- `deviceKeySha256` is the unpadded base64url SHA-256 of the Mac's 65-byte X9.63 public key, so a copied document is useless on another Mac.
- `entryId` is the script ID for an assignment and the request ID for anything else.
- A body may not be empty, hold a NUL or start with a byte order mark (U+FEFF).
- An entry names its user, `root` or `signed-in-user`. No reader may supply a default.
- The four `BREWMDM_PACKAGE_*` parameter names belong to package entries only.
- Sixteen bodies at the size limit do not fit in one payload. An issuer must check the encoded size as well as the counts, and leave entries out.
- `finishedAt` is never before `startedAt`. If the clock steps back while a script runs, the runner sets `finishedAt` to `startedAt`. Otherwise the server refuses the record and the result is lost.
- A runner keeps an unsent result and tries to send it for 28 days. After that it drops the result and counts it in `droppedResults`. A document lasts one day, so the server must keep it for at least 29 days to match a late result.
- A run is evidence. Match it to a document signed for the authenticated Mac before use.
- The status names the policy key the runner trusts in `keyEpoch`, `keyFingerprint` and `pinned`. They are present together, or all absent when it trusts no key. A `ready` runner always sends them. `keyFingerprint` is the unpadded base64url SHA-256 of the 65-byte X9.63 public key and identifies the key, because two keys can share an epoch. `pinned` is true when an administrator's pin set the key. The server signs that Mac's work with the key named here.
- The policy root answer is only as good as the TLS connection it arrived on. The runner must compare `origin` with the address an administrator set, record the answer once, and never replace it from a later answer. The record cannot carry a signed key change. Those will use a separate record in a later batch.

## Vectors

[`script-work-v1.json`](../vectors/script-work-v1.json) holds valid records, changes that move one member to its limit and one past it, raw texts, records padded to an exact size, and signed envelopes with the refusal each must produce. The signing key was made for this file and was not kept. A later signed case may carry its own `publicKey`, made and discarded the same way, which replaces the trusted key for that case.

## Consumer disposition

- **Control plane:** Repin. Sign and serve documents, and record runs and status.
- **macOS agent:** Repin. The root runner uses the Swift codecs. The daemon passes the records through and does not interpret them.
- **Linux agent:** No change.

Existing records, limits and pins are unchanged.
