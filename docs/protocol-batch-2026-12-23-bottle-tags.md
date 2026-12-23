---
kind: reference
reader: integrator
---

# Bottle tags for any macOS release, and four unused limits

This cut changes which `bottleTag` values the Homebrew inventory content v2 accepts, and removes four limits that no consumer reads. It is a major release, `2.0.0`, because it removes one accepted value and four generated constants.

## Why

The [catalogue availability contract](protocol-batch-2026-08-18-catalogue-platform-availability.md) listed four tags: `arm64_tahoe`, `x86_64_tahoe`, `arm64_linux` and `x86_64_linux`. Homebrew names a bottle after the macOS release it was built for, and uses `all` for a bottle that every platform can pour. A Mac on a later release could therefore not name the bottle it would pour, and no device could name an `all` bottle. An endpoint had to report `no-bottle` for a package that has one.

A list of release names would need a new protocol revision for every macOS release. The rule below does not name releases.

## Tag rule

The syntax stays `^[a-z0-9]+(?:_[a-z0-9]+)*$`. The bound stays `bottleTagAsciiBytes: 64` in `schema/protocol-limits.v1.json`. This table replaces the closed mapping of the earlier contract.

| `bottleTag` | Platform | Architecture |
| --- | --- | --- |
| `arm64_<release>`, where `<release>` is not `linux` | `macos` | `arm64` |
| `arm64_linux` | `linux` | `arm64` |
| `x86_64_linux` | `linux` | `x86_64` |
| `all` | either | either |

- A validator must refuse every other tag, and a tag that does not fit the platform and architecture beside it.
- A validator must not compare `<release>` with a list of known releases. The tag shows which bottle the endpoint selected. It does not prove which macOS release the endpoint runs.
- `x86_64_tahoe` is no longer accepted. Homebrew never publishes that name: its Intel macOS tags are the bare release, such as `sequoia`. A bare release is refused, as before, so an Intel Mac can name only `all`.
- `bottle` still requires a tag, and every other status still requires null. The cask rules do not change.

`bottleTag` is the exact tag of the bottle that the endpoint would pour. That can be the tag of an earlier macOS release, because Homebrew pours an older bottle when the current release has none.

## Canonical form and hash revision

The hash revision stays `brewmdm.homebrew-inventory-content/v2.2` and the schema ID stays `urn:brewmdm:protocol:homebrew-inventory-content:v2`. No member, order, encoding or meaning changes, so content that both revisions accept has the same canonical bytes and digest. A new hash revision would make every existing report invalid for a new server without changing one byte of what it describes.

## Removed limits

| File | Removed key |
| --- | --- |
| `schema/email-limits.v1.json` | `accountEndpointMaximum` |
| `schema/email-limits.v1.json` | `accountInFlightOperationMaximum` |
| `schema/operation-campaign-limits.v1.json` | `maximumCampaignTargets` |
| `schema/operation-campaign-limits.v1.json` | `globalActiveTargetSlots` |

The generated Go, Swift and TypeScript constants go with them. Each key was a server-side product limit, not a bound on a wire record. No schema or decoder used one. `formatVersion` stays 1, because the remaining keys keep their meaning.

## Vectors

`bottleTagCases` in `vectors/valid/homebrew-catalogue-availability-v2.json` lists accepted and refused tags, and names whether the `schema` or the bound in the `limits` file refuses each one. The Go, Swift and TypeScript decoders, the schema test and the capture check all read the same list. The captures and the golden inventory vector do not change.

## Revision and rollout

A validator of an earlier revision refuses the whole inventory report that carries a new tag, not only the entry. Consumers must therefore adopt this revision in this order.

1. Control plane: in scope after it repins. Every server must run this revision before any endpoint sends a new tag. It must not use a removed constant.
2. Agent core: in scope. It selects the tag, so it must report a new one only after step 1.
3. macOS agent: in scope through the agent core.
4. Linux agent: re-validated and unaffected. It sends no availability records and reads none of the removed limits.

The [mirror artefact admission](protocol-batch-2026-11-29-homebrew-mirror-artefact-admission.md) records have their own open tag syntax and do not change.
