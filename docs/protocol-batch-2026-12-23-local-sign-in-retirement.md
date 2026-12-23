---
kind: reference
reader: integrator
---

# Remove the limits of local human sign-in

People sign in through an identity provider. This cut removes the limits and contracts that only served passkeys, emailed sign-in links, invitations and account recovery. It is a major release, `4.0.0`, because it removes generated constants.

## Change

Removed files:

- `schema/email-magic-link-v2-contract.v1.json`
- `schema/email-magic-link-v2-limits.v1.json`
- `schema/invitation-admission-contract.v1.json`
- `schema/invitation-limits.v1.json`

Removed fields:

| Source | Fields |
| --- | --- |
| `browser-auth-limits.v1.json` | the passkey ceremony sizes (credential ID, client data, attestation object, authenticator data, signature, user handle, challenge, transports, nesting depth), `bootstrapTokenBytes` and the three `recoveryCode` fields |
| `email-limits.v1.json` | every `recovery` field |
| `email-magic-link-limits.v1.json` | every field except `formatVersion` and the four `canonicalEmail` bounds |
| `retention-maintenance-limits.v1.json` | `invitationMaintenanceCadenceSeconds` and `invitationMaintenanceBatchSize` |

`retention-maintenance-contract.v1.json` no longer lists the `invitation` domain.

## What stays

Session lifetimes and token sizes, `webauthnChallengeLifetimeSeconds` (it bounds how long a secret reveal approval lasts), the outer request size, the OIDC limits, the email send quotas and the canonical email address bounds.

No wire format, request, response or digest changes.

## Consumers

The control plane reads some of the removed constants and must stop doing so when it repins. The endpoint agents and the shared agent core read none of them, so a repin changes nothing for them.
