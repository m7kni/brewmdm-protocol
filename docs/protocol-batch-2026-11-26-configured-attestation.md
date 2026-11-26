# Protocol batch: configured Homebrew attestation opt-in

This freezes the protocol-only part of #152 (configured attestation vocabulary) for control-plane
#250 (attestation configuration) and #1091 (configured-state visibility). It cuts only the
closed configuration record from the [planning assessment](protocol-batch-2026-11-25-linux-platform-and-mirror-planning.md).
It neither enables a fleet setting nor adds an install-verification record.

## Wire and hash boundary

Add `urn:brewmdm:protocol:brew-configuration:v2` with required `hashRevision` equal to
`brewmdm.brew-configuration/v2`. Keep the other required members `revision`, `issuedAt` and
`settings`; each entry is exactly `{ "name": ..., "value": ... }`. Keep the existing names,
per-name types and integer ranges. Add exactly the case-sensitive name
`HOMEBREW_VERIFY_ATTESTATIONS` with a JSON boolean value. A name can appear at most once across
the whole array, even when values differ. Empty `settings` is valid. Unknown members, unknown
names, missing fields, null, aliases and coercions are refused. No revision fallback or partial
application. In particular, v1 refuses both the v2 discriminator and the new name under v1.

The v2 bounds live in `schema/brew-configuration-v2-limits.v1.json`. The setting count equals
the closed vocabulary size. Byte, depth and node budgets stay at the v1 values; legacy setting
integer ranges are unchanged. `revision` stays non-negative and monotonic in use; v2 caps it at
the largest integer that all three bindings can represent exactly. On the wire, numeric fields
use canonical unsigned decimal integers. `issuedAt` is a real RFC 3339 calendar date and time,
with uppercase `T`, uppercase `Z` or a numeric `±HH:MM` offset, optional decimal fractional
seconds and no leap-second spelling. Validate the JSON Schema with `date-time` format checking
on. The schema describes parsed values; the strict raw entry points also enforce the ingress
budgets, reject duplicate decoded member names and reject non-canonical integer spellings before
they can be normalised by a JSON parser.

This is a parallel revision, not an amendment to v1. Keep v1 schema, decoders, canonical bytes
and digests unchanged. No new canonicalisation or digest algorithm, signature or receipt is
specified here. Changing the discriminator changes the document bytes and thus any digest of
those bytes, even with the same settings. Do not rewrite historical stored documents, digests or
signed bytes, and do not substitute a digest from another revision. A digest identifies the bytes
used by its consumer; the public encoders are not a new cross-language digest contract. Under the
[compatibility policy](compatibility.md) this is an additive minor-release change, not a patch.
This candidate leaves package versions and release timing to the cut owner.

## Meaning of the configured value

| Setting in the accepted document | Intended meaning on a supported managed Homebrew child |
| --- | --- |
| `true` | Opt in by setting exactly `HOMEBREW_VERIFY_ATTESTATIONS=1`. |
| `false` | Explicitly request no managed opt-in. Remove the variable; never emit `0` or `false`, which are non-empty and enable the upstream boolean. This does not disable upstream defaults or user-managed verification. |
| No entry | No managed setting. Use the fresh sanitised baseline; never inherit a previous managed value. |

Preserve unrelated environment and safety settings. The [pinned Homebrew source](https://github.com/Homebrew/brew/blob/92a04e281172a19ed0ff9a2a1855ffe649ee57cb/Library/Homebrew/env_config.rb)
explains the presence semantics. It is not proof of behaviour on any installed build. The inverse
`HOMEBREW_NO_VERIFY_ATTESTATIONS`, credentials, per-install policy and any new command authority,
receipt field, provenance report or configuration channel are out of scope.

An acknowledgement proves receipt, not activation or verification. An effective report can say
which local configuration document was accepted, not whether a subprocess ran a verifier,
which prerequisites it met or what an installation verified. Label the value **configured**.
Keep intended and effective true, false and absent distinct from no report. A stale or
revision-mismatched report does not establish convergence. The existing authenticated fetch and
digest acknowledgement are not an object signature. Activation remains off until the existing
channel has independently reviewed authenticity, replay and capability selection, and the actual
child, prerequisites and egress have been proved on the supported build. Do not use this opt-in
in the offline mirror path without a separate containment proof of no public egress or fallback.

## Consumer dispositions

| Consumer | This slice and proof still required |
| --- | --- |
| Protocol Go, Swift and TypeScript | Real v2 readers at the strict raw-byte entry points. Verify the shared configuration vectors, v1 refusal, and the bounds. |
| Control plane (including console) | Existing service and HTTP routes read v1 only. A pin update by itself will only compile. A future reader must prove create, delivery, acknowledgement, effective read-back and the intended/effective UI distinctions, with unsupported clients kept on the existing path and no silent downconversion. |
| macOS agent | The v1 store, synchroniser and child environment are unchanged. A pin update by itself will only compile. Do not reuse v1's generic `false` to `0` mapping for this name. After the trust gate, prove verified delivery, restart/read-back and the actual managed child environment with a capture executable. Prove the old or unsupported path and offline mirror remain unaffected. |
| Agent core | No Brew configuration reader. At repin, prove the compiled revision read-back and unchanged shared inventory fixtures. |
| Linux agent | No Brew configuration reader. At repin, prove offline observe and pin equality on amd64 and arm64; this is not configuration support. |

No consumer edits, repins, activation or release are part of this candidate.
