# Browser authentication limits in v5.0.0

The generated API no longer publishes bounds for recovery sessions. No supported
record uses them. Remove references to these keys before repinning. There is no
replacement, and general session limits do not stand in for them.

The change removes `recoverySessionIdleLifetimeSeconds`,
`recoverySessionAbsoluteLifetimeSeconds`, `recoverySessionTokenBytes` and
`recoverySessionCsrfTokenBytes` from `schema/browser-auth-limits.v1.json`.
Swift and TypeScript expose the keys on `BrowserAuthLimitsV1` and
`browserAuthLimitsV1` respectively in earlier releases. Go uses the
`BrowserAuth` prefix and capitalises the first letter of each key.

This is a source break only. The limits file keeps its format version and all
other values. No wire record, decoder, vector or hash revision changes as a
result of this removal. Consumers pin the new release commit and verify its
package and archive against the new checksums.
