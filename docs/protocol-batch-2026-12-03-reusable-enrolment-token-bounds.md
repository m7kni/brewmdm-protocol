# Protocol batch - reusable enrolment token bounds, 2026-12-03

Reusable enrolment tokens let an operator set up a fleet without issuing a separate authorisation for each device. Reusable issuance has its own ceilings; it does not raise the ceilings for existing one-use authorisations.

## Contract

[`device-authentication-limits.v2.json`](../schema/device-authentication-limits.v2.json) is the authority for `maximumReusableEnrollmentTokenUses` (successful enrolments per token) and `reusableEnrollmentTokenLifetimeSeconds` (lifetime in seconds from issuance). Both ceilings are inclusive at issuance. Neither changes the expiry semantics of an issued token. The boundary vectors describe the exact ceiling and the first value above it for each input, without containing a token or making an issuance request.

`maximumPreauthorizationUses`, `preauthorizationLifetimeSeconds`, `maximumPreauthorizationMintBatch` and `preauthorizationReservationLifetimeSeconds` still govern one-use pre-authorisation. This batch does not change claim or prepare records, schema IDs, canonical bytes, proof framing, credential length or response-signing trust. The control plane owns issuance and redemption, including scope, expiry, revocation and counting successful uses.

## Consumer disposition

- **Control plane:** Repin and select the new bounds only for reusable issuance. Exercise both ceilings and their first out-of-range values on the issuance path; keep the existing one-use limits.
- **macOS agent and shared agent core:** No transport change is needed for this limits-only cut. Re-run existing claim and one-use conformance at repin.
- **Linux agent:** Older Linux agents continue to have the same one-use wire contract while they update. Re-run their existing enrolment conformance when repinning through agent core.

The limits registry and its generated Go, Swift and TypeScript APIs change the protocol commit identity and release inputs, not message digests or proof bytes. Existing pins retain their original contract. This batch does not repin a consumer or publish a release.
