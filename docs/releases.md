# Release and supply-chain procedure

## Release authority

Every consumer pins a full Git commit object ID. A release tag or GitHub
release helps humans discover that commit but never overrides it. Lockfiles
must resolve the same object and retain the dependency integrity digest.

The v1.5.0 TypeScript dependency is the committed
`artifacts/brewmdm-protocol-1.5.0.tgz`, fetched through a raw GitHub URL whose
path contains the full 40-hex release commit. pnpm must retain its independent
SHA-512 integrity. The package has no install/prepare authority. The
`just package-check` gate verifies the package contents and installed API.
SwiftPM consumers use the repository URL with `.revision("<full-commit>")` and
the root `BrewMDMProtocol` product. Go consumers use the `go` module directory
at that same exact revision.

Check the control plane's Go module pin against its CI checkout pin. For an
endpoint that uses both the protocol and shared agent core, check its direct
protocol revision against the revision embedded in the selected core release.
Resolve the pin in the consumer's own manifests and lockfiles. Resolving the
same revision is necessary, but it does not prove the consumer uses or
validates a particular field.

## Refreshing the archive checksum

When only release documentation changes, run `node scripts/prepare-release.mjs`
from the repository root. This uses the committed TypeScript package without
rebuilding it. Before the release is cut, commit the refreshed active manifest
under `release/`, not the local archive under `dist/release/`. The **Release
archive** CI job runs `just release-check` to reproduce the archive and compare
the committed manifest. A matching manifest does not publish a release or
change a consumer pin.

## Preparing the v1.5.0 release

1. On the hosted runner, run `just release-prepare` from the exact source
   candidate. It checks the bindings, prepares the package and builds the bundle
   and checksum manifest.
2. Commit `artifacts/brewmdm-protocol-1.5.0.tgz` and
   `release/v1.5.0/SHA256SUMS`. Keep
   `dist/release/brewmdm-protocol-v1.5.0.tar.gz` as a release asset only.
3. Require the full hosted gate on the exact release revision. Verify that
   regeneration yields the same three files byte for byte.
4. Confirm the released-tag ruleset prevents updating or deleting `v*` tags.
5. Create a draft GitHub release in this repository at that exact commit.
   Attach the `.tgz`, `.tar.gz` and `SHA256SUMS` before publication. Do not publish
   to a package registry.
6. Read back the published release, tag object, asset sizes and checksums.

GitHub immutable releases must be enabled before publication. Once published,
the associated tag and assets cannot be changed. Release artefacts are not
dependency inputs if immutability cannot be independently read back.

The gzip operating-system header is fixed to the format-neutral value `255`, so
both archives use the same header on macOS and Linux. The manifest uses SHA-256
and deterministic asset names; it does not claim a digital signature.

## Historical release lines

For v1.2.0, v1.3.0 and v1.4.0, retrieve the package and manifest from the exact release
commit, not from a later branch. The v1.5.0 preparation commands do not refresh
those paths.

Use the exact v1.0.0 release commit to retrieve its archived package and manifest.
The v1.1.0 preparation commands do not refresh those paths.

The v1.0.0 bundle retains the v0.1 inventory, v0.2 enrollment/authentication and
v0.3 lifecycle contracts, preserves v0.4.0 as immutable historical evidence,
and adds instance-bound effective-policy/bootstrap/transition v2 schemas,
TypeScript/Swift/Go conformance implementations, pure evaluators and
monotonic-state checks.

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
