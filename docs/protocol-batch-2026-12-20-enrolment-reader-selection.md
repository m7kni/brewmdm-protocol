# Confirmed reader selection for interactive Mac enrolment

Before constructing a proposal, an approved interactive Mac posts `{}` as `application/json` to `POST /agent/v1/enrollment/reader-selection`. Use the existing interactive claim authentication on the same authorised origin. Do not follow redirects or send identifiers, proposed values or hints in the body. The server accepts only an empty JSON object. Send `Cache-Control: no-store` on every outcome and never reuse a cached result.

- **200** with `application/json`: the Owner confirmed one exact, still eligible selection for this approved claim. Return the [closed selection](../schema/device-enrollment-reader-selection.v1.schema.json) from that record and the claim reservation, never from a suggestion, preference or proposal.
- **204** with no body: an approved ordinary claim with no selection. Only this outcome permits starting the ordinary path.
- **403**: refuse missing approval, unavailable authority, ambiguity, withdrawal, expiry or stale installation. Preserve existing authentication failures. Never turn an invalid selection into no selection.
- **404** on device-only origins: the route is absent. No protected-file or preauthorised lookup exists.

Any other status, network error or invalid response stops the attempt. Once paired, even a later 204 cannot authorise an ordinary retry.

## Response and checks

The `schemaId` is `urn:brewmdm:protocol:device-enrollment-reader-selection:v1`. Compare `instanceId`, `claimId`, `deviceId` and `keyId` with the held instance, authenticated claim and reserved agent device and key. `enrolmentId` and `authenticationGeneration` identify the current MDM device channel and its Authenticate generation. `occurrenceId` identifies this specific Owner confirmation, not just its target. All seven are nonzero lower-case hyphenated UUIDs as in the [paired proposal](protocol-batch-2026-12-17-enrolment-reader-pair-proposal.md).

`expiresAt` is an unsigned JSON integer in Unix seconds, no sign, decimal or exponent. It cannot outlive the claim or selection. The readers check format, not the clock. Require current time strictly before expiry. Recheck the same occurrence, current installation and approval at challenge and fresh signed completion. Refuse mismatches or replacement even for the same target. Only successful completion can establish a link.

Use `minimumUnixSeconds`, `maximumUnixSeconds`, `ingressBytes`, `nestingDepth` and `aggregateJsonNodes` from [commitment v1 limits](../schema/device-enrollment-commitment-limits.v1.json). Accept one UTF-8 JSON object without a byte order mark, duplicate, missing, null or additional members or trailing values. Member order and JSON whitespace are immaterial. Unlike the proposal, this response is not hashed. Neither occurrence nor expiry adds a proposal field. No signature, digest revision, challenge, status or ordinary claim changes.

## Integration

Pin the same protocol revision in the control plane and macOS agent before enabling paired enrolment. Verify the served outcomes and the client's refusal and retry behaviour together. Agent core and the Linux agent retain ordinary enrolment and should run their existing conformance checks on repin. The Go and Swift readers and source schema add no TypeScript package API or route implementation.
