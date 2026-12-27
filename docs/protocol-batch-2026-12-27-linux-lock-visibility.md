# Linux formula lock visibility

A manifest can describe macOS and Linux on arm64 and x86_64. The v1 schema
keeps the original macOS records and their canonical bytes. Existing readers
reject the extension. Send the original form to those readers. A Linux formula
operation capability grants no authority to apply a lock.

## Wire records

A manifest that declares Linux requires `platformDetails` on every formula.
The array contains one record per declared platform with `os`, `architecture`
and `dependencies`. An optional `unavailableReason` gives a nonempty printable
ASCII explanation when there is no bottle. A platform must have exactly one
bottle or a reason. All platforms can be unavailable. Each dependency must
name a different formula in the manifest. An available formula can depend
only on available formulae on that platform.

The formula's shared `dependencies` array stays empty in this form. A macOS
only manifest uses the original shared list, omits `platformDetails` and
requires one bottle on each platform. A reader must never infer availability
from a bottle for another architecture.

## Canonical bytes and consumers

Sort details by OS then architecture and each dependency list by identity.
All lists reject duplicates. The existing SHA-256 digest covers these fields.
The platform and bottle maxima in
`schema/version-lock-visibility-limits.v1.json` rise to four. The same
platform limit bounds the details. Each list uses the existing dependency
limit and explanations use the reason byte limit. Ingress limits, signed
assignments, receipts and reader claims stay unchanged.

Go, Swift and TypeScript share canonical vectors. The Linux agent reads
the native platform for local visibility. The control plane and Mac agent
can keep their existing macOS records. This contract delivers no artefacts,
changes no policy and authorises no command.
