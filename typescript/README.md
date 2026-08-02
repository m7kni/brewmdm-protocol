# `@brewmdm/protocol`

TypeScript bindings and the reference implementation for the BrewMDM Homebrew
inventory protocol. JSON Schema 2020-12 and the language-neutral rules in the
[`brewmdm/protocol`](https://github.com/brewmdm/protocol) repository are
authoritative.

```ts
import {
  decodeHomebrewInventoryContentV1,
  hashHomebrewInventoryContentV1,
} from "@brewmdm/protocol";

const content = decodeHomebrewInventoryContentV1(receivedBytes);
const digest = await hashHomebrewInventoryContentV1(content);
```

Use the byte-oriented decoders for untrusted wire input. Parsed-value validators
cannot prove that original JSON bytes had unique member names or remained within
the encoded-byte ingress limit.

Fixed conformance data is exported under `@brewmdm/protocol/vectors/*`. Consumers
pin the package artifact through the full release commit URL and lockfile
integrity; no package registry version, branch, tag, or release asset is
dependency authority for v0.1.
