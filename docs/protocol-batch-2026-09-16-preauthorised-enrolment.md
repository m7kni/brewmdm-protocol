# Protocol batch — one-use pre-authorised enrolment, 2026-09-16

## Status and revision boundary

This document freezes BMP-0021 before its schema, binding, codec, vector, package and release-artifact changes. It adds a one-use pre-authorised enrollment path while preserving the existing claim-consumption challenge, enrollment completion object, ordinary proof domain and 13-frame proof codec byte-for-byte.

The cut adds the closed pre-authorised claim initiation, created and opaque refused messages, the four closed prepare/reconciliation request and response branches, their closed replay continuations and repair object, and approval provenance v1. A capability never supplies placement, group, platform, custody, approver or device authority. No secret-derived value enters approval provenance.

## Wire contract

Prepare is `POST /agent/v1/enrollment/preauthorized/prepare`; reconciliation is `POST /agent/v1/enrollment/preauthorized/reconcile`. Prepare requests and reconciliation requests carry the immutable coordinate, public key and verified fingerprint, fresh attempt and request nonces, endpoint variant, proposed device name, a nonempty strictly decreasing duplicate-free trusted response-signing epoch array, and a canonical low-S P-256 P1363 signature. A first prepare additionally carries the 32-byte capability; recovery and reconciliation do not.

Responses bind the same coordinate, current nonce, route and mode. They carry a signer epoch selected from the authenticated request array and a canonical low-S P1363 server signature. `replayable` alone carries a closed continuation. Reconciliation's `terminal-consumed` alone may carry the closed Owner repair link. Optional objects are absent rather than null.

The dedicated request codecs contain 16 two-byte-length-framed fields and the response codecs contain 19. Their epoch array and optional continuation/repair fields use RFC 8785 canonical JSON bytes. They are independent of the existing 13-frame proof codec and its eight-byte integer framing.

## Bounds and strict ingress

`device-authentication-limits.v2.json` freezes `maximumPreauthorizationMintBatch` at 500, `preauthorizationLifetimeSeconds` at 86400, `maximumPreauthorizationUses` at 1 and `preauthorizationReservationLifetimeSeconds` at 300. It retains all existing bounds including 32-byte credentials, 16 KiB enrollment ingress, two-byte frame lengths, and the existing challenge and session limits.

All languages reject duplicate or unknown members, missing, null or wrong-branch fields, malformed canonical encodings, wrong lengths, invalid P-256 points, high-S signatures, noncanonical frame encodings, trailing frames, unsorted or duplicate epochs, and epochs outside 1 through JavaScript's maximum safe integer. Epoch validation is separate from Unix-seconds validation.

## Authority and lifecycle boundary

A signed response is accepted only for the outstanding route, mode, coordinate, proposal, nonce and locally pinned signer epoch. It never installs a trust key. `terminal-without-binding` gains revoked-equivalent cleanup and interactive fallback only after the authenticated terminal response and the required durable local cleanup ordering. `terminal-consumed` permits only the signed Owner repair transfer.

The server's prepare outcomes, reservations, reconciliation and repair links, response-signing references, tombstones, signer custody and retirement accounting, transactions and audit vocabulary are BMC-0117 implementation work. This batch adds no server persistence schema or audit names.

## Consumer disposition and release

Go, Swift and TypeScript receive generated schema bindings plus hand-written strict transport and dedicated codec validation. Conformance vectors cover each frame position and every accepted/rejected class. Control-plane, agent-core and macOS-agent pins are not changed in this batch; no production behavior is claimed.

After the complete released inputs are present, `just release-prepare` refreshes the archive checksums and `just check` validates the revision.

## Corpus

The shared conformance corpus and the seam the three codecs are written against are frozen separately in `protocol-batch-2026-09-16-preauthorised-enrolment-corpus.md`.
