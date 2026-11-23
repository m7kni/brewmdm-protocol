# Protocol batch 2026-11-23: canonical integers in the shared v2 predecode

Status: cut with this change. #65 (BMP-0026).

## What changes

The shared v2 transport predecode of device authentication v2 (the enrolment and authentication
transport decoders in Go, Swift and TypeScript) accepts a number only in its canonical unsigned
decimal spelling: `0`, or a nonzero digit followed by digits. It refuses a sign (including `-0`),
a leading zero, a fraction (`1.0`) and an exponent (`2e0`, `2E+0`) with the existing
invalid-JSON refusal, before any message type or field rule reads the value.

## Why

The predecode accepted any well-formed JSON number and the value-level helpers then read it as a
double, so a proof challenge carrying `protocolVersion` `2e0` or `expiresAt` `1785753900.0` was
accepted by every v2 message type except the pre-authorised ones, which enforced canonical numbers
themselves. The canonical guarantee therefore depended on the entry point. It now lives in the one
shared predecode, and the pre-authorised enrolment messages reach it through the shared enrolment
dispatch.

## Exact scope

- Every number in an enrolment or authentication v2 transport message. All of them are unsigned
  integers (protocol version, serializer version, unix seconds, key epochs), so no valid message
  narrows.
- Wire set narrowing: a message that spelled one of those integers as a fraction, with an
  exponent, with a leading zero or with a sign, or that carried a negative number anywhere, was
  accepted by some decoders and is now refused by all of them.
- Not in scope: other protocol records decoded through the shared TypeScript helper keep their own
  number rules (the helper's canonical mode is opt-in), and no numeric bound moves. Every bound
  stays in the `*-limits.v1.json` files.

## Proof

Shared invalid vectors in `vectors/invalid/device-authentication-v2.json` (the `inline-text`
raw source) are consumed by the Go, Swift and TypeScript suites. Negative and fractional epochs in
the pre-authorised invalid corpus are now refused by the predecode in Swift as they already were
in TypeScript.

## Hash revisions

No schema, limits file or signed byte layout changes. No hash revision moves.
