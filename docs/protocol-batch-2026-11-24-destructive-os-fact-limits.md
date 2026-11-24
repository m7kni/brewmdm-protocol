# Protocol batch 2026-11-24: destructive OS-fact freshness limits

Status: scope frozen for this cut.

## Limits contract

`schema/destructive-os-fact-limits.v1.json` takes custody of the existing control-plane
limits for the OS version observed before Device Lock or Erase. Its entire record is
`formatVersion` (`1`), `osFactMaximumAgeSeconds` (`86400`) and
`osFactRefreshWaitSeconds` (`60`). The age limit remains inclusive. The wait limit still
bounds how long preflight waits for a refresh of a stale observation. Neither value, unit
nor interpretation changes. The limits file, not this note or a consumer copy, owns the bounds.

Generation rejects an unsupported format, missing or unknown fields, and bounds that are
not positive integers that can be represented exactly in all bindings. The file is a build
input, not a transport record. Go exposes the `protocol.DestructiveOSFactLimitsV1` constant
prefix, Swift exposes `DestructiveOSFactLimitsV1`, and TypeScript exports
`destructiveOSFactLimitsV1` at its package root. The control plane switches its Go reader
to those constants and removes its old source in the A5 (destructive preflight) follow-up.
It must prove the freshness boundary and wait through the consumer paths, not just compile.

## Canonical validation and compatibility

- #65 (shared v2 integer grammar): the earlier [canonical integer cut](protocol-batch-2026-11-23-canonical-integers.md)
  already aligned Go, Swift and TypeScript. Recheck the shared ingress and pre-authorised
  enrolment conformance. This cut does not change the transport decoders or the corpus.
- #67 (legacy effective-policy quoting): compare benign v2 and v3 payloads using the supported
  public canonicalisers and independent expected JSON. A quoting difference changes the
  payload digest and therefore the signed preimage. This is a diagnostic, not authority to
  change accepted bytes. Keep v2, v3, v4 and historical vectors untouched. A separate cut
  would need a compatibility decision for existing signed artefacts plus real signature
  and cross-language interoperation proof under the new contract.

No transport schema, signed byte layout or hash revision changes here. No new decoder is
needed for the limits file at runtime. Do not repeat the landed decoder or vector hardening,
change workflows, repin siblings, publish a release, or take up later protocol issues here.

## Consumer hand-off

Control-plane is the limits reader. Agent-core, macOS-agent and Linux-agent do not need a
new limits reader; revalidate their protocol pins and affected authentication and policy
paths in lockstep after merge. Agent-core repins first, then macOS-agent and Linux-agent
align their direct and core-resolved protocol revisions. The TypeScript package adds the
limits export but makes no existing export or behaviour change.
