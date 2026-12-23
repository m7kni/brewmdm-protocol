# Release and supply-chain procedure

## Release authority

A release is identified by its full Git commit object ID. How consumers pin and
check one is in [Pinning a consumer](docs/compatibility.md#pinning-a-consumer).
The `just package-check` gate verifies the package contents and installed API.

## Refreshing the archive checksum

When only release documentation changes, run `node scripts/prepare-release.mjs`
from the repository root. This uses the committed TypeScript package without
rebuilding it. Before the release is cut, commit the refreshed active manifest
under `release/`, not the local archive under `dist/release/`. The **Release
archive** CI job runs `just release-check` to reproduce the archive and compare
the committed manifest. A matching manifest does not publish a release or
change a consumer pin.

## Preparing the v4.0.0 release

1. On the hosted runner, run `just release-prepare` from the exact source
   candidate. It checks the bindings, prepares the package and builds the bundle
   and checksum manifest.
2. Commit `artifacts/brewmdm-protocol-4.0.0.tgz` and
   `release/v4.0.0/SHA256SUMS`. Keep
   `dist/release/brewmdm-protocol-v4.0.0.tar.gz` as a release asset only.
3. Require the full hosted gate on the exact release revision. Verify that
   regeneration yields the same three files byte for byte.
4. Confirm the released-tag ruleset prevents updating or deleting `v*` tags.
5. Merge the release-please pull request for that version. It adds only
   `CHANGELOG.md` and the manifest, tags `vX.Y.Z` there and leaves a draft GitHub
   release; that commit is the release commit. The pull request stays red until
   its version has been cut. Attach the `.tgz`, `.tar.gz` and `SHA256SUMS` to the
   draft, add the statements this file asks of release notes, then publish. Do not
   create another release or tag by hand, or publish to a package registry.
6. Read back the published release, tag object, asset sizes and checksums.

GitHub immutable releases must be enabled before publication. Once published,
the associated tag and assets cannot be changed. Release artefacts are not
dependency inputs if immutability cannot be independently read back.

The gzip operating-system header is fixed to the format-neutral value `255`, so
both archives use the same header on macOS and Linux. The manifest uses SHA-256
and deterministic asset names; it does not claim a digital signature.

## Historical release lines

For v1.2.0 to v3.0.0, retrieve the package and manifest from the exact release
commit, not from a later branch. The v4.0.0 preparation commands do not refresh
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
