# Protocol batch — catalogue platform availability, 2026-08-18

> Version `2.0.0` replaces the closed `bottleTag` mapping below. See [bottle tags](protocol-batch-2026-12-23-bottle-tags.md).

## Status and batched revision boundary

This document freezes the BMP-0011 part of the Wave 46 protocol batch before any schema edit. It is
one contract inside the same immutable revision as BMP-0007 and BMP-0009, followed by one repin per
consumer.

The affected record is `HomebrewInventoryCatalogueMetadataEntryV2`, the
`catalogueMetadataEntry` definition inside `homebrew-inventory-content:v2`. This is not the separate
control-plane `catalogue-entry:v1` API record. Add one required closed `availability` object to every
metadata entry:

| Member | Frozen contract |
|---|---|
| `platform` | Closed enum `macos` or `linux`. |
| `architecture` | Closed enum `arm64` or `x86_64`. |
| `status` | Closed enum `bottle`, `no-bottle` or `hard-refused`. |
| `bottleTag` | Required string-or-null. Non-null only for `bottle`, and then it is the exact feed tag used for the decision. |

The object describes the platform-filtered source from which this metadata entry was projected. It is
not a single global Boolean. `bottle` means the captured feed advertises a prebuilt binary for the
exact platform/architecture and `bottleTag`. `no-bottle` means the formula is present but that feed
contains no bottle checksum. It means **no prebuilt binary for this platform**, not cannot-install;
the package manager may still attempt a source build. `hard-refused` means the package kind is
structurally unsupported on that platform, currently casks off macOS, and always has a null
`bottleTag`.

The `bottleTag` bound has one authority:
`bottleTagAsciiBytes: 64` in `schema/protocol-limits.v1.json`. Go, Swift and TypeScript consume its
generated value and a cross-language test asserts all three use 64. The closed syntax is
`^[a-z0-9]+(?:_[a-z0-9]+)*$`. A `bottle` record with null, a non-bottle record with a tag, or a tag
whose architecture/platform disagrees with the other members is invalid.

The accepted mapping is deliberately closed for this revision:

| `bottleTag` | Platform | Architecture |
|---|---|---|
| `arm64_tahoe` | `macos` | `arm64` |
| `x86_64_tahoe` | `macos` | `x86_64` |
| `arm64_linux` | `linux` | `arm64` |
| `x86_64_linux` | `linux` | `x86_64` |

Any other tag, zero or multiple file tags for a claimed `bottle`, or disagreement with the producer's
compiled architecture and immutable BMP-0009 enrolled platform is refused rather than guessed. A new
macOS release tag therefore requires a protocol revision. The control plane independently requires
every availability platform to equal the endpoint's immutable enrolled platform before
materialisation; authenticated inventory cannot change platform authority.

Architecture in this revision is an authenticated but untrusted endpoint observation, not immutable
enrolment authority. The endpoint must derive it from its compiled target rather than caller input,
but the control plane does not let it decide eligibility or compliance. The independent
platform/architecture baseline is authoritative; endpoint availability confirms or disagrees with
that baseline, and every disagreement is retained for operator visibility. This explicitly rejects
the suggested endpoint-wins precedence in BMC-0044.04 until a later signed immutable architecture
contract exists. An endpoint can already suppress inventory entirely, so its observation is useful
diagnostics, not authority to hide non-compliance.

## Real captured feed basis

The source vector is derived through the exact production command boundary,
`brew info --json=v2 --formula wget mas`, on both platforms. The complete two-formula JSON outputs,
not re-authored formula objects, are committed under
`vectors/captures/homebrew-catalogue-availability/` together with one deterministic extraction/check
script. The capture manifest records command, time, host platform, Homebrew version, container image
digest where applicable, raw-output byte count and SHA-256. The check script hashes the captured
bytes, strictly parses them, selects the exact `wget` and `mas` records, and derives availability only
from `versions.bottle` and the exact keys of `bottle.stable.files`.

The macOS capture ran on macOS 27 arm64 with Homebrew `6.0.18-27-g62a8784`. The Linux capture ran the
official `ghcr.io/homebrew/brew:latest` image pinned by observed manifest digest
`sha256:d5e95b4fe27ce67f628d29ef3b03c9333ff6bb702f148216ac5675133fbd36a7` under
`--platform linux/amd64`, reporting Ubuntu 24.04.4, x86_64 and Homebrew 6.0.18. These captures exercise
the same JSON shape decoded by `HomebrewInventorySourceV2.decodeCatalogueMetadata`.

A third real Linux capture runs `brew info --json=v2 --cask firefox` in that same digest-pinned
x86_64 container and preserves the complete cask record. Its `depends_on.macos` member is the
production-shaped hard-refusal signal. The relational rule is closed: `cask + linux` must be
`hard-refused` with a null tag; `cask + linux + bottle`, `cask + linux + no-bottle`, and every
`formula + hard-refused` record are invalid. This capture and the negative relational vectors are
required even though the currently commissioned collector requests formulae only.

For independent upstream custody, the capture also records the complete internal JWS feed hashes
downloaded on 2026-08-18 from the active default API base,
`https://formulae.brew.sh/api/internal/`:

| Feed | Raw bytes | SHA-256 | Payload metadata |
|---|---:|---|---|
| `packages.x86_64_linux.jws.json` | 15,569,854 | `a10b49546cecb0f36f5421fea39f0fd15fc08a05fb22efa732a8bd9818aed480` | Homebrew `6.0.18-27-g62a8784`, tag `x86_64_linux`, generated `1787085906` |
| `packages.arm64_tahoe.jws.json` | 15,652,272 | `410de0f55ecdcf3d1e787c2dd03dd76484675a562c185629cddce9d9d9178851` | Homebrew `6.0.18-27-g62a8784`, tag `arm64_tahoe`, generated `1787085852` |

The production-shaped captures prove all required formula cases:

- Linux `wget` has `bottle_checksum`, so it projects `bottle` with `x86_64_linux`.
- Linux `mas` has no `bottle_checksum`, so it projects `no-bottle` with a null tag.
- macOS `wget` and `mas` both have `bottle_checksum`, so each projects `bottle` with
  `arm64_tahoe`.

The two full 15 MB JWS feeds are not release artifacts. Their hashes are supplemental evidence; the
durable, reproducibly checked source of protocol vectors is the complete two-formula production JSON
captured from `brew info`. This prevents a plausible hand-written object plus an unrelated feed hash
from satisfying conformance.

## Existing command boundary

Production projection remains inside the existing formula-metadata collection boundary. Its raw
decoder is extended to retain the bounded `versions.bottle` flag and exact
`bottle.stable.files` keys already present in that command's output. No new package-manager command,
network route or privilege path is introduced. Current macOS collection requests formula metadata
only, although its decoder can already represent casks. Therefore this cut defines `hard-refused` for
a future authorised Linux/cask producer but does not claim the current macOS collector emits it.
The real Firefox capture proves the protocol mapping for that future producer; it does not authorize
a new current-product command.

The availability member participates in canonical v2 content, advancing the batch's v2 hash revision
from `brewmdm.homebrew-inventory-content/v2.1` to
`brewmdm.homebrew-inventory-content/v2.2`. Generated Go, Swift and TypeScript models, strict
validators, canonical writers, conformance vectors and release artifacts change together.

## Consumer boundary

The protocol cut proves real-capture-derived representation and cross-language agreement. A repin
alone proves compilation. Product code is proven to read the field only when its existing metadata
projection supplies the tuple/status and downstream catalogue materialisation tests exercise the
closed states.
