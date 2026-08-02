# Repository boundary

## Decision

This repository is the Apache-2.0, language-neutral compatibility boundary
between BrewMDM implementations. It owns released wire definitions,
canonicalization rules, resource limits, fixed conformance vectors, and
deterministically generated consumer bindings.

The dependency direction is deliberately one way:

```text
brewmdm/protocol
       ↑
brewmdm/control-plane     brewmdm/macos-agent
```

The protocol cannot import or encode AGPL application authority. The control
plane and agent consume an immutable protocol commit. They remain responsible
for transport authentication, tenant authority, persistence, source-data
collection, policy, operations, and deployment behavior.

## Initial extraction

Version 0.1 extracts only normalized Homebrew inventory content, metadata, and
snapshot values already needed on both sides. Raw `brew info --json=v2`
parsing is source normalization and stays outside this repository. Endpoint
enrollment, identity, desired state, operation results, update manifests, and
public OpenAPI fragments require separate versioned design work before they can
enter this boundary.

This narrow first release avoids making TypeScript types or control-plane
implementation details the protocol source and gives the future Swift agent a
genuinely independent conformance target.
