# Protocol batch: standalone Command Line Tools facts

A Mac can have standalone Command Line Tools without a readable package receipt. The report
keeps file observations separate from the receipt version so a missing receipt does not turn
an installed set of tools into a reported absence. This is an observation, not proof of
compiler compatibility, a licence, the active developer directory or binary provenance.

## Record

`schema/device-facts.v4.schema.json` has ID `urn:brewmdm:protocol:device-facts:v4`, hash
revision `brewmdm.device-facts/v4` and platform `macos`. It is a separate closed record with
all existing Mac v3 members and their meanings, plus a required `commandLineTools` object.
V4 does not define a Linux branch. V1 through v3 schemas, decoders and digests stay unchanged.

The object has exactly three required members. `state` is one of `installed`,
`not-installed`, `incomplete` or `undetermined`. Installed means both standalone tool files
were observed; not-installed means both were definitely missing or unusable; incomplete means
one was observed and the other was definitely missing or unusable; undetermined means file
inspection could not resolve at least one of them.

For `installed`, `path` is the literal `/Library/Developer/CommandLineTools`; `version` is
an unmodified receipt string or null if no usable receipt version was available. The entire
version is a non-empty string of ASCII digit components separated by single dots. Do not
interpret it as semantic versioning or normalise its components. For every other state,
`path` and `version` must both be null. Write both nulls explicitly. `collectedAt` is the
sample time; there is no separate per-field time or receipt identity.

## Bounds and bytes

`schema/device-facts-v4-limits.v1.json` owns the receipt version byte bound.
`schema/device-facts-limits.v1.json` still owns the inherited bounds and receiver future-skew
limit. The public strict decoders validate original bytes and reject duplicate members before
typed decoding. The v4 canonical digest includes the revision and the new object. An HTTP
receiver's observation digest is still over the exact request bytes, not the canonical digest.

## Adoption

This cut changes neither a consumer pin nor any producer. A control-plane reader must adopt
and prove the exact new revision through authenticated ingestion, storage and readback before
any Mac begins sending it. Every receiver that can read a stored v4 head needs the new reader,
including after a writer rollback. A newer legacy head is a full replacement, not a source
from which to recover older tools data. The Mac producer remains off this revision; agent-core
has no facts to emit, and Linux continues to use v3 when reporting. A repin alone proves no
readback or emission. Inventory display, posture, remediation, bootstrap and rollout are
outside this cut.
