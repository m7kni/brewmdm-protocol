---
kind: reference
reader: integrator
---

# A larger budget for sign-in starts

This cut raises the budget that every identity-provider sign-in start draws on, and states its refill in milliseconds. It is a major release, `3.0.0`, because it removes one generated constant.

## Why

Starting a sign-in needs no credential, and one budget serves everyone. At 30 starts with one more every two seconds, a single client could spend it and stop other people from signing in. Offices and schools often sign in from one address, so the budget for each source that a server keeps in front of it must be generous, and the shared budget far larger again.

A whole number of seconds cannot state a refill faster than one a second.

## Change

`schema/oidc-limits.v1.json`:

| Field | Before | After |
| --- | --- | --- |
| `authorizationStartGlobalBurst` | 30 | 600 |
| `authorizationStartGlobalRefillSeconds` | 2 | removed |
| `authorizationStartGlobalRefillMilliseconds` | none | 100 |

The budget holds at most 600 starts and gains one every 100 milliseconds, which is ten a second.

No wire format, schema or digest changes.

## Consumers

The control plane is the only reader of these two fields. It must take the refill in milliseconds when it repins. The endpoint agents do not read them, so a repin changes nothing for them.

The budget for each source is server policy and is not a protocol value.
