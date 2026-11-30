# Protocol batch - reusable enrolment token bounds, 2026-11-30

Reusable enrolment tokens allow an operator to set up a fleet without a separate authorisation for each device. Their issuance ceilings are separate from the one-use prepare flow, which retains its existing ceilings.

## Authority and scope

The authoritative registry is [`device-authentication-limits.v2.json`](../schema/device-authentication-limits.v2.json). `maximumReusableEnrollmentTokenUses` caps the number of devices at 10,000. `reusableEnrollmentTokenLifetimeSeconds` caps the lifetime at 31,536,000 seconds (365 days). Both ceilings are inclusive at issuance. They do not change the point at which an issued token expires.

`maximumPreauthorizationUses`, `preauthorizationLifetimeSeconds`, `maximumPreauthorizationMintBatch` and `preauthorizationReservationLifetimeSeconds` continue to govern the one-use flow as before. There are no changes to claim records, schema IDs, canonical bytes, proof framing, credential length or response-signing trust. Issuance and claiming state remain outside this repository.

## Consumer disposition

The same registry generates Go, Swift and TypeScript constants. This changes the protocol commit identity and release inputs, not message digests or proof bytes. Existing pins keep their original contract.

- The control plane must select the new constants for reusable issuance after repinning, while the one-use path keeps its current constants. Consumer proof must cover each exact ceiling and the first value above it on the issuance path.
- The macOS agent and agent-core transport need no change for these issuance limits. A later repin should re-run existing claim conformance; a protocol-only check is not proof of enrolment.
- The Linux agent inherits the protocol through agent-core. Re-run existing conformance at repin; no Linux issuance behaviour changes here.

There is no release, consumer repin or deployment in this batch's source change.
