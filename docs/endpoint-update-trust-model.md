# Endpoint update trust model

## Current status

The checked-in trust-root artifact contains freshly generated staging roots marked `test-only`.
They cannot authorize a production update: production verification accepts only a root whose
individual `eligibility` is `production`. There is no artifact-wide trust mode.

The Swift core product exposes only production verification. Test-root verification is in the
separate optional `BrewMDMProtocolTestTrust` product, which a production endpoint target does not
link. TypeScript and Go retain explicitly named test-vector verification functions; each accepts
only a root marked `test-only`.

Production promotion is a human release operation. It requires distinct production keypairs for
both roles, external custody of both private keys, and provisioning of the release private key into
the protected release workflow. Until all of those steps are complete, no root is eligible for
production verification.

## Two roots, two authorities

`schema/endpoint-update-trust-roots.v1.json` defines two official roles:

- `projectRelease` signs an endpoint update manifest. The manifest binds the package digest and
  size, package identifier, Developer team identifier, release version, compatibility window,
  channel, rollout ring, rollback floor, and validity interval.
- `rollback` signs a rollback directive. The directive binds the exact current-manifest digest,
  exact target-manifest digest, rollback floor, and validity interval.

The roles have distinct root IDs, public keys, and private-key custody. A signature from the release
root never authorizes rollback. A rollback-root signature never authorizes a release manifest. The
generator rejects a root ID or public key reused across roles, and shared vectors exercise release
signature substitution on a rollback directive.

Each role has one `active` root and an `overlap` set. The signed document names the root ID, so a
verifier selects exactly one eligible public key rather than trying every key. Every root also has
an explicit `eligibility`: `production` or `test-only`.

The cryptographic profile remains the existing protocol profile: ES256/SHA-256 with a P-256 key, an
uncompressed SEC1 public key sized by `publicKeyBytes`, an IEEE-P1363 low-S signature sized by
`signatureBytes`, and strict unpadded base64url encoding. Deterministic, length-prefixed protocol
frames are the signed bytes. Root provisioning does not change the algorithm or encoding.

## Layering with Apple release controls

The endpoint-update signature supplements Developer ID signing, notarisation, and stapling. It does
not replace them.

## Ordered rollout rings

Endpoint update rollout documents use the ordered device-ring vocabulary `canary`, `early`, and
`broad`. A release has one separately signed manifest for each ring; the rollout document records
the identifier and digest of each pre-signed manifest and never signs one itself. Devices receive
only the manifest selected for their assigned ring. Ring state and promotion history are served
rollout metadata, not an authority to mint manifests or rollback directives.

Apple's checks establish the developer identity and platform assessment of the package. The update
manifest separately establishes that this exact package, digest, version, target, rollout state,
and rollback floor is the artifact BrewMDM intended to release. The endpoint verifies both layers,
plus the package identifier, Developer team, compatibility, digest, size, and rollback floor,
before staging.

## Private-key custody

### Project release root

The release private key lives in **OpenBao**, not in a repository secret. As of 2026-08-08 there is
no `BREWMDM_ENDPOINT_UPDATE_RELEASE_PRIVATE_KEY_BASE64` repository secret and one must not be
recreated: an earlier revision of this document instructed exactly that, and following it would
reintroduce a durable credential in the place this design removed it from.

The protected package workflow reads the key at run time from the KV v2 path
`secret/brewmdm/macos-agent`, key `brewmdm_endpoint_update_release_private_key_base64`. Access is a
GitHub OIDC exchange against a JWT role whose bound claims pin the repository, the numeric owner, the
`refs/heads/main` ref, and a self-hosted runner environment; a job anywhere else is rejected at login
rather than merely scoped down afterwards. The issued token is valid for minutes, not for the
lifetime of a secret. The workflow's only write permission is `id-token`, which confers no repository
write.

The workflow remains manually dispatched, restricted to `main` and the known release actor. It
decodes the key into the same mode-restricted temporary signing directory used by the Apple signing
material, passes only its path to the manifest signer, and deletes the entire directory in the
unconditional cleanup step. The signer verifies that the private key matches the active public root,
normalizes the signature to low-S form, verifies its own output, and refuses `test-only` roots unless
the build is explicitly declared a test build. Key content does not appear in source, arguments,
logs, artifacts, or release evidence.

The Apple signing certificates, their passphrase, the provisioning profile, and the three notary
credentials moved to the same OpenBao path in the same change. The repository holds one secret for
this workflow: the protocol deploy key, which `actions/checkout` needs before any step could fetch
anything.

Pull-request and ordinary CI workflows have no release-root credential.

The vault is reachable only over the tailnet, so the release path now depends on that host being up
and unsealed. A failure reading the secret is infrastructure, not a bad commit.

### Declared test and production builds

The protected workflow takes a required `trust_mode` input, `test` or `production`. A test build
may link the explicit `BrewMDMProtocolTestTrust` product; a production build must not. The produced
artifact's name carries the declared variant, so a test-signed package cannot be mistaken for a
production one after download.

This is a declaration, not a relaxation. A test manifest is signed by a root whose `eligibility` is
`test-only`, and the production verification APIs reject those roots, so a test build can never be
applied by a production endpoint.

### Rollback root

The rollback private key stays offline in an operator-controlled, mode-restricted secrets path
outside every repository. It must never be a GitHub secret, workflow environment value, CI file, or
release artifact.

There is deliberately no repository workflow or unattended command that signs rollback directives.
For a rollback, the operator constructs the exact closed directive, signs the protocol-defined bytes
on the trusted operator machine, independently verifies the result against the embedded rollback
public root, and publishes only the signed directive. CI verifies directives but cannot create one.

## Production provisioning and promotion

Promotion is one reviewed change, not a partial rollout:

1. Generate independent P-256 production keypairs for `projectRelease` and `rollback` in the
   operator-controlled external secrets path.
2. Put only the two public keys and new unique root IDs in the trust-root artifact. Mark them
   `production`. Test roots may remain present only with `test-only` eligibility; production
   verification will reject them.
3. Write only the release private key to `secret/brewmdm/macos-agent` in OpenBao, replacing the
   staging value under the same key name so the workflow needs no edit. Keep the rollback private key
   offline; it must never enter the vault, a repository secret, a workflow environment, a CI file, or
   a release artifact.
4. Make the new active roots eligible for `production`; retain any staging roots only as
   `test-only` overlap roots where they remain needed for test vectors.
5. Run every protocol conformance test, the macOS endpoint-update tests, the protected-workflow
   policy tests, and both complete repository gates. Independently inspect the workflow for rollback
   signing or rollback private-key references; there must be none.
6. Release the signed, notarised, stapled package and its signed endpoint-update manifest together.

A missing key, a key/public-root mismatch, a loose private-key file mode, a test-only root on the
production path, or a missing vault value fails closed.

All endpoint-update JSON decoders enforce `outerIngressBytes`, `nestingDepth`, and
`aggregateJsonNodes` from `schema/endpoint-update-limits.v1.json` before materialising a typed
message. Delivery response `pollAfterSeconds` is additionally a transport-lexical contract: the
JSON token must use canonical unsigned decimal integer spelling. Fractional, exponent, signed, and
negative-zero spellings fail closed even when a generic JSON data model would treat them as the same
mathematical integer.

### Promotion is not only a keypair ceremony

Verified against the code 2026-08-08, because the six steps above read as though it were.

`BrewMDMProtocol` contains the production verifier only. The optional
`BrewMDMProtocolTestTrust` Swift product owns the test-root verifier entry points; an agent test
target must declare that dependency explicitly, while a production target omits it from the link
graph. Test verification selects only roots marked `test-only`; production verification selects only
roots marked `production`. The two decisions are per root, not a mutable or artifact-wide switch.

Promotion therefore requires adapting any agent endpoint-update tests that still link the optional
test-trust product and deciding what happens to staging-signed vectors. Plan it as a ceremony **plus**
a code change, or it stalls half-done with a red suite.

## Rotation without a flag day

The overlap duration is defined by `rootRotationOverlapSeconds` in
`schema/endpoint-update-limits.v1.json`; implementations and documentation do not restate it.

### Release-root rotation

1. Generate a new release keypair outside the repository and keep the new private key out of CI.
2. Add the new public root to `projectRelease.overlap` in an endpoint build while the old root remains
   active. Release that build using the old active key.
3. Wait for the overlap interval and verify that the overlap-bearing build has reached the intended
   fleet population.
4. Promote the new root to `active`, retain the old root in `overlap`, and replace the protected
   release secret with the new private key in the same release window.
5. Sign with the new active root. Devices carrying the overlap root accept it; lagging devices still
   accept an old-root manifest during the bounded overlap.
6. After another measured overlap interval and fleet read-back, remove the retired root in a later
   endpoint release.

### Rollback-root rotation

1. Generate the successor rollback keypair offline.
2. Add only its public root to `rollback.overlap` and distribute that endpoint build through the
   ordinary release path. The successor private key remains offline.
3. After the overlap interval and fleet read-back, promote the successor to `active` and retain the
   predecessor in `overlap`.
4. Sign any later rollback directive by hand with the active offline key. During overlap, directives
   name the exact intended root ID; the release root is never a substitute.
5. Remove the retired rollback public root only after another measured overlap and fleet read-back.

Root removal is therefore a later release than root introduction. Rotation never requires every
endpoint to change trust at the same instant.

## Loss or suspected compromise

### Release root

Immediately disable the protected release credential and stop publishing update manifests. Do not
use a suspected key to authorize its own successor. If an uncompromised successor public root was
already distributed in overlap, promote it, remove the compromised root, provision the successor
release secret, and ship through the protected workflow. Endpoints that never received that overlap
root require an independently distributed Developer ID-signed, notarised, and stapled installer.

If no successor was pre-positioned, all affected endpoints require that independent distribution
path. The rollback key does not sign a replacement release and must remain offline.

### Rollback root

Stop issuing rollback directives and secure or destroy the suspected offline material. The release
key cannot substitute for the rollback key. If a clean successor was already distributed in overlap,
promote it and remove the suspected root in the next endpoint trust artifact. Otherwise distribute a
new rollback public root through an independently trusted endpoint installer before rollback can
resume.

Previously accepted rollback floors remain durable. Key loss or rotation does not reset them, and a
rollback directive never permits later ordinary updates below the stored floor.
