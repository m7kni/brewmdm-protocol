# Account-driven enrollment limits v1 batch

## Scope and revision consequences

This additive batch publishes `schema/account-driven-limits.v1.json` for the separate employee authentication and MDM bearer described by DES-230C. It does not introduce an Apple wire record, enable enrollment, select trust anchors, change profile rights, or authorize an additional credential-bearing URL. Existing records and hash revisions do not change. The immutable repository revision and release archive do change.

The batch generates `accountDrivenLimitsV1`, `AccountDrivenLimitsV1`, and Go package `accountdriven` constants. Each language exposes a strict numeric bound validator. These helpers enforce inclusive byte/count/duration limits; they do not authenticate a device, measure a stream before reading it, implement a rate limiter, or establish a revocation transaction. The future control-plane implementation must apply them at those boundaries. No local fallback or environment override is authorized.

## Sources and defensible policy

Apple primary source: https://developer.apple.com/documentation/devicemanagement/implementing-the-simple-authentication-account-driven-enrollment-flow

Apple says: “The service can define the format of the access token — the client treats it as an opaque token.” Apple also says: “The client securely stores the access token for use when authorizing subsequent requests to the service.” These passages authorize a service-defined opaque credential, not an Apple-mandated numeric lifetime. Apple says the callback “needs to include an access-token query item” and that the web flow completes with an “HTTP 308 permanent redirect response”. All numeric values below are BrewMDM design policy, not claims about Apple limits.

| Key | Value | Checkable rationale and rejected alternative |
| --- | ---: | --- |
| `formatVersion` | 1 | First independent account-driven policy format; not a wire hash revision. |
| `tokenBytes` | 32 | Exactly 256 bits from a cryptographic random generator makes brute-force guessing infeasible. Encode as unpadded base64url for the sole custom-scheme callback. Reject shorter credentials and variable-size IdP credentials. |
| `tokenLifetimeSeconds` | 2592000 | Absolute 30-day upper bound from issuance limits a stolen bearer to a finite monthly reauthentication window. No sliding renewal. A console-like short lifetime would repeatedly interrupt ongoing MDM; an unbounded bearer leaves exposure unlimited. Earlier revocation remains mandatory. This is a maximum, not a promise of validity. |
| `ceremonyLifetimeSeconds` | 600 | Ten minutes accommodates interactive employee MFA while bounding unused initial/browser authorization state. Independent value, not an alias of the OIDC attempt lifetime. Reject indefinite pending ceremonies. |
| `requestBodyBytes` | 1048576 | One MiB caps the initial signed property list and employee callback ingress, both expected to be small identity exchanges. It is not a limit for unrelated MDM check-in or assets. Reject borrowing an unlimited general MDM body allowance. |
| `signatureBytes` | 65536 | 64 KiB bounds CMS parsing separately from the body and accommodates a small certificate chain with substantial DER overhead. Validate the encoded CMS input before allocating its parse tree. Reject unbounded signature headers. |
| `redirectLocationBytes` | 4096 | Four KiB accommodates the fixed callback prefix plus a 43-character encoding of the credential, and canonical HTTPS authentication URLs, without allowing arbitrarily large response headers. This is a byte ceiling, not authorization to follow redirects or customize the callback. |
| `maximumSigners` | 1 | Exactly one signer avoids ambiguous identity authority. Reject multiple-signer selection heuristics. |
| `maximumCertificates` | 8 | At most eight embedded certificates allows a leaf and several intermediates with rotation overlap while bounding chain search. Pinned trust policy still decides acceptance; this count does not establish real Apple chain compatibility. Reject arbitrary CMS certificate bags. |
| `globalActiveCeremonies` | 1024 | Caps durable pending ceremony state for one instance. With the global start bucket below, saturation takes at least roughly half an hour without expiry, while ten-minute expiry normally keeps steady state below this cap. Reject unlimited pending state. |
| `accountActiveCeremonies` | 3 | Allows concurrent enrollment on several employee devices while preventing one approved account monopolizing state. This count is keyed by verified mapping, never an attacker-supplied discovery hint. Reject one-only admission that breaks concurrent legitimate enrollment. |
| `authenticationStartGlobalBurst` | 30 | Maximum bucket capacity per instance allows a small arrival burst while limiting unauthenticated creation work. Reject unlimited bursts. |
| `authenticationStartGlobalRefillSeconds` | 2 | Minimum seconds per one restored slot yields at most 30 sustained starts per minute per instance. Reject a per-request reset or a capacity-sized refill. |
| `authenticationStartAccountBurst` | 5 | Maximum bucket capacity per approved account allows retries but remains finite; active-state cap is independent. Reject treating the discovery identifier as account authority. |
| `authenticationStartAccountRefillSeconds` | 60 | Minimum seconds per one restored slot yields at most one sustained start per minute per approved account. Global ingress still applies before identity is verified. Reject an unbounded retry loop. |

## Enforcement contract

The generated constants are the sole numeric authority. Hand-written validators accept a known bound key and a nonnegative integer in inclusive range. `tokenBytes` is exact. Refill intervals have a minimum (slower refill is safe), not a maximum. All other bounds are maxima. Byte inputs, durations, signer/certificate counts and bucket capacities must be positive. Active ceremony counts may be zero. Unknown keys, fractional/nonfinite/negative values, zero for positive-only bounds, and values beyond the bound refuse. `formatVersion` is metadata and not a selectable bound.

The helper's input is a measurement or proposed policy, not an Apple record. Counts and byte sizes must be measured by the caller; lifetime is issuance-to-absolute-expiry, not token age alone. The caller must also check current expiry and revocation under its mutation locks. Admission and bucket updates must be atomic, and a full bucket never bypasses the active-state cap. Tests compare each generated value to the limits source and execute acceptance/refusal around each bound in Go, Swift and TypeScript.

## Consumers and deliberately deferred work

- Control-plane: repinned by the root in REPIN this loop; the follow-up design and implementation must consume this file's helpers. Protocol tests cannot prove service ingress or revocation enforcement.
- Agent-core: additive constants and helpers only; no current reader or changed existing record. Not repinned in this loop. Root records a follow-up pin task in dependency order.
- macos-agent: additive constants and helpers only; no current reader or changed existing record. Not repinned in this loop. Root records the follow-up after agent-core.
- Linux agent: reserved pre-bootstrap consumer, no executable reader; no repin or bootstrap in this batch.
- TypeScript package: additive exports and reproducible package archive included here.
- Documentation site: the normal protocol documentation sync is allowed by D161-15; root observes its triggered deploy after landing, not this lane.

No consumer pins, Apple account registration, trust material, authenticated Apple calls, live tenant proof or device-recorded exchange are included. Security review must assess the policy values before landing; recorded-device proof of chain-size suitability remains an activation prerequisite, never a guessed trust fallback.
