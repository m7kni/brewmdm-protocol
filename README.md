# BrewMDM Protocol

This repository is the language-neutral source for independently consumable
BrewMDM wire contracts. Version 0.1 contains only the normalized Homebrew
inventory protocol shared by the AGPL control plane and the future Apache-2.0
macOS agent.

The authoritative source is JSON Schema 2020-12 under `schema/`. TypeScript and
Swift bindings are generated deterministically and checked against the same
golden vectors. Neither implementation defines the wire format.

## Version 0.1 surface

- `urn:brewmdm:protocol:homebrew-inventory-content:v1`
- `urn:brewmdm:protocol:homebrew-inventory-metadata:v1`
- `urn:brewmdm:protocol:homebrew-inventory-snapshot:v1`
- canonical JSON for the number-free schema subset
- SHA-256 content digests encoded as unpadded base64url
- byte-oriented ingress limits and duplicate-member rejection
- TypeScript and Swift conformance APIs

Application authority does not live here. Tenant, membership, session,
recovery, WebAuthn, persistence, policy, operation, enrollment, and deployment
contracts remain in their implementation repositories until a later protocol
version deliberately extracts them.

## Development

Requirements:

- Node 24.18.0
- pnpm 11.18.0 through Corepack
- Swift 6.1 or newer

```bash
corepack enable
pnpm install --frozen-lockfile
pnpm check
```

Do not edit generated files directly. Change the language-neutral source,
update fixed vectors, regenerate both language bindings, and run the complete
gate.

## Consumption

BrewMDM implementation repositories pin a released protocol by its full Git
commit object ID and retain package-lock integrity. Tags and releases are
discovery metadata, not dependency authority. See
[`docs/compatibility.md`](docs/compatibility.md) and
[`docs/releases.md`](docs/releases.md).

TypeScript consumers install the committed
`artifacts/brewmdm-protocol-0.1.0.tgz` through a
`raw.githubusercontent.com/brewmdm/protocol/<full-commit>/...` URL. SwiftPM
consumers use this repository URL with an exact revision and the
`BrewMDMProtocol` product. Neither lane uses a floating branch or tag.

## Licence

Copyright 2026 BrewMDM contributors. Licensed under the Apache License 2.0; see
[LICENSE](LICENSE) and [NOTICE](NOTICE).
