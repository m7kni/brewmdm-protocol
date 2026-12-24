# Linux formula reader

A Linux agent can declare that it can run a Homebrew formula operation inside
its containment boundary and durably record the start before execution. This
is an additive change for a minor release.

## Wire contract

The reader candidate tag is `urn:brewmdm:protocol:reader-capability-candidate:v11`.
The only accepted `readerCapabilities` array is
`["linux-formula-operations-reader/v1"]`. It covers install, upgrade and
uninstall of a tap-qualified formula using the existing operation v1
messages. It grants no authority over taps, casks or scripts. It changes no
policy payload, operation message or limit.

The candidate uses the device authentication v2 limits, original body digest
and ordered set digest framing used by v10. A candidate is an unauthenticated
claim. Bind its exact bytes to the device and key during authentication.
Use the resulting session to check support before sending work and before
accepting a start. Keep the existing result reconciliation rules.

## Compatibility

Publish the bindings and fixtures before updating consumers. Servers and
agents can adopt the minor release independently. Older servers reject the
new tag. Agents may still connect with an earlier reader set for the work it
supports. No earlier set implies Linux formula support. An agent must wait
until it can provide containment and durable start before claiming v11.
