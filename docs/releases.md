# Release and supply-chain procedure

## Release authority

Every consumer pins a full Git commit object ID. A release tag or GitHub
release helps humans discover that commit but never overrides it. Lockfiles
must resolve the same object and retain the dependency integrity digest.

The v1.0.0 TypeScript dependency is the committed
`artifacts/brewmdm-protocol-1.0.0.tgz`, fetched through a raw GitHub URL whose
path contains the full 40-hex release commit. pnpm must retain its independent
SHA-512 integrity. The package has no install/prepare authority and is
reproduced byte-for-byte by `just package-check`. SwiftPM consumers use the
repository URL with `.revision("<full-commit>")` and the root
`BrewMDMProtocol` product. Go consumers use the `go` module directory at that
same exact revision.

Check the control plane's Go module pin against its CI checkout pin. For an
endpoint that uses both the protocol and shared agent core, check its direct
protocol revision against the revision embedded in the selected core release.
Resolve the pin in the consumer's own manifests and lockfiles. Resolving the
same revision is necessary, but it does not prove the consumer uses or
validates a particular field.

## Refreshing the archive checksum

When only release documentation changes, run `node scripts/prepare-release.mjs`
from the repository root. This uses the committed TypeScript package without
rebuilding it. Commit the refreshed `release/v1.0.0/SHA256SUMS`, not the local
archive under `dist/release/`. The **Release archive** CI job runs
`just release-check` to reproduce the archive and compare the committed
manifest. A matching manifest does not publish a release or change a consumer pin.

## Preparing the v1.0.0 release

1. Regenerate the Go, Swift and TypeScript bindings and review the changed output.
2. Build the committed TypeScript package artifact.
3. Build the release bundle and committed checksum manifest from those tracked
   inputs.
4. Run the complete local gate and verify regeneration and repacking make no
   changes.
5. Push the commit and wait for terminal CI success for that exact SHA.
6. Confirm the released-tag ruleset prevents updating or deleting `v*` tags.
7. Create a draft GitHub release at that exact commit, attach the pre-built
   artifacts and checksum manifest, then publish it.
8. Read back the published release, tag object, asset sizes, and checksums.

For v1.0.0, prepare and check the artifacts with:

```bash
just package-prepare
just release-prepare
just check
```

The release commands produce and verify:

- `artifacts/brewmdm-protocol-1.0.0.tgz`
- `dist/release/brewmdm-protocol-v1.0.0.tar.gz`
- `release/v1.0.0/SHA256SUMS`

Attach the `.tgz`, `.tar.gz`, and `SHA256SUMS` as the v1.0.0 GitHub release
assets. GitHub immutable releases must be enabled before publication. Once
published, the associated tag and assets cannot be changed. Release artifacts
are not dependency inputs if immutability cannot be independently read back.

The v1.0.0 bundle retains the v0.1 inventory, v0.2 enrollment/authentication and
v0.3 lifecycle contracts, preserves v0.4.0 as immutable historical evidence,
and adds instance-bound effective-policy/bootstrap/transition v2 schemas,
TypeScript/Swift/Go conformance implementations, pure evaluators and
monotonic-state checks.
The gzip operating-system header is fixed to the
format-neutral value `255`, so both archives reproduce byte-for-byte on macOS
and Linux. The manifest uses SHA-256 and deterministic asset names; it does not
claim a digital signature.

## Historical release lines

The v0.4.0 release published the effective-policy v1 surface in
`brewmdm-protocol-0.4.0.tgz`. It remains immutable evidence for exact-commit
consumers and does not imply instance-bound v2 support.

The v0.3.0 release published the device-lifecycle surface in
`brewmdm-protocol-0.3.0.tgz`; it remains immutable for exact-commit consumers
and does not imply effective-policy or policy-root transition support.

The v0.2.0 release published the enrollment/authentication surface in
`brewmdm-protocol-0.2.0.tgz`; it remains immutable for exact-commit consumers
and does not imply lifecycle support.

The v0.1.0 release published `brewmdm-protocol-0.1.0.tgz`,
`brewmdm-protocol-v0.1.0.tar.gz`, and `SHA256SUMS` for the inventory-only
surface. Those assets remain valid evidence for consumers pinned to that exact
release commit, but do not describe either newer package or release bundle.

## SBOM, provenance, and signing

The repository gate uses a read-only GitHub token. It does not publish a signed
artifact, SPDX SBOM, SLSA provenance statement, or GitHub artifact attestation.
Release notes must state that plainly.

Adding any of those artifacts requires a separately reviewed workflow change:
generate the evidence from the exact release commit, grant only the documented
job-level permission, attach it to the draft, verify its subject digest against
the release bundle, and read it back after publication. The evidence file and
its checksum then become release inputs. A package-manager dependency listing
or GitHub-generated source archive must not be presented as an SPDX SBOM or
provenance attestation.
