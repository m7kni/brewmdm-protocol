# Release and supply-chain procedure

## Release authority

Every consumer pins a full Git commit object ID. A release tag or GitHub
release helps humans discover that commit but never overrides it. Lockfiles
must resolve the same object and retain the dependency integrity digest.

The TypeScript dependency is the committed
`artifacts/brewmdm-protocol-0.1.0.tgz`, fetched through a raw GitHub URL whose
path contains the full 40-hex release commit. pnpm must retain its independent
SHA-512 integrity. The package has no install/prepare authority and is
reproduced byte-for-byte by `pnpm package:check`. SwiftPM consumers use the
repository URL with `.revision("<full-commit>")` and the root
`BrewMDMProtocol` product.

## Preparing a release

1. Regenerate both language bindings and review the changed output.
2. Build the committed TypeScript package artifact.
3. Build the release bundle and committed checksum manifest from those tracked
   inputs.
4. Run the complete local gate and verify regeneration/repacking makes no
   changes.
5. Push the commit and wait for terminal CI success for that exact SHA.
6. Confirm the released-tag ruleset prevents updating or deleting `v*` tags.
7. Create a draft GitHub release at that exact commit, attach the pre-built
   artifacts and checksum manifest, then publish it.
8. Read back the published release, tag object, asset sizes, and checksums.

For v0.1, artifact preparation and the final no-drift gate are:

```bash
pnpm package:prepare
pnpm release:prepare
pnpm check
```

GitHub immutable releases must be enabled before publication. Once published,
the associated tag and assets cannot be changed. Release artifacts are not
dependency inputs if immutability cannot be independently read back.

## Artifacts

The published assets are `brewmdm-protocol-0.1.0.tgz`,
`brewmdm-protocol-v0.1.0.tar.gz`, and `SHA256SUMS`. The source schemas, fixed
vectors, generators, generated TypeScript and Swift bindings, licence files,
and committed npm package are deterministic release-bundle inputs. The
gzip operating-system header is fixed to the format-neutral value `255`, so
both archives reproduce byte-for-byte on macOS and Linux. The manifest uses
SHA-256 and contains deterministic asset names. It does not claim a digital
signature.

GitHub's automatically generated source archives are convenience downloads and
are not listed in the committed manifest because GitHub creates them after the
commit.

## SBOM, provenance, and signing

The v0.1 repository gate uses a read-only GitHub token. It does not publish a
signed artifact, SPDX SBOM, SLSA provenance statement, or GitHub artifact
attestation. Release notes must state that plainly.

Adding any of those artifacts requires a separately reviewed workflow change:
generate the evidence from the exact release commit, grant only the documented
job-level permission, attach it to the draft, verify its subject digest against
the release bundle, and read it back after publication. The evidence file and
its checksum then become release inputs. A package-manager dependency listing
or GitHub-generated source archive must not be presented as an SPDX SBOM or
provenance attestation.
