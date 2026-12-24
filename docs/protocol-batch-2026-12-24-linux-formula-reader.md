# Linux formula reader

A Linux agent can declare that it can run a Homebrew formula operation inside
its containment boundary and durably record the start before execution. This
is an additive change for a minor release.

## Wire contract

The reader candidate tag is `urn:brewmdm:protocol:reader-capability-candidate:v11`.
The only accepted ordered reader set pairs Linux formula execution with upgrade
safety, version ceiling enforcement and version lock visibility. The exact
tokens and order live in the v11 candidate schema. A device must understand
all four terms before it offers to run an operation. Omitting any one of
them would leave the worker unable to check the plan against signed policy.

Use the existing signed formula policy, including its upgrade safety rules,
formula ceilings and device lock assignment when present. This set claims
no group projection, local writes, tap changes, casks or scripts. Install,
upgrade and uninstall retain the operation v1 messages and limits.

The candidate uses the device authentication v2 limits, original body digest
and ordered set digest framing used by v10. The expanded set changes both digests.
The earlier single-token claim is invalid. A candidate is an unauthenticated
claim. Bind its exact bytes to the device and key during authentication.
Use the resulting session to check support before sending work and before
accepting a start. Keep the existing result reconciliation rules.

## Compatibility

Publish the bindings and fixtures before updating consumers. Servers and
agents can adopt the minor release independently. Older servers reject the
new tag. Agents may still connect with an earlier reader set for the work it
supports. No earlier set implies Linux formula support. An agent must wait
until it can provide containment and durable start before claiming v11.
