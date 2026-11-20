# Review the BrewMDM wire contract

## What this is

The protocol repository defines the wire formats the control plane and device agents share. Go, Swift and TypeScript consumers pin exact Git revisions. The JSON Schema files in `schema/` define the contract that the three language bindings implement.

## What must stay true

- Preserve the meaning, units, accepted values and nullability of an existing schema ID. For a contract change, ask which consumer reads it and what proves compatibility at its pin. Compilation alone is insufficient evidence that a consumer uses a field correctly.
- Apply the corresponding `*-limits.v1.json` bounds before strict transport decoding. Across the affected bindings, check boundary and one-over cases, malformed input and duplicate decoded member names.
- Keep canonical and signed bytes stable for each existing revision. Check framed inputs and receiver checks together. The hand-derived valid and invalid vectors under `vectors/` anchor the byte, digest and signature expectations across implementations.

## Where to look hardest

- Read schema, generator and handwritten decoder changes together. Trace a changed field from the schema through the generated binding to the production decoder and its conformance cases.
- For enrollment, device authentication and policy trust, inspect changes to canonical representation, signed fields, proof registration and freshness checks. Check that the affected implementations agree on the same accepted input and the same rejection cases.
- Check `typescript/package.json`, `Package.swift` and the release/package scripts for changes to consumer entry points or existing artifacts. These files define what exact-revision consumers receive.

## What CI already reports

The gate reports formatting, lint, license and secret findings and regenerated files that differ from the committed bytes. Focus review on wire behavior, compatibility and gaps in those checks. Review handwritten vectors and tests as contract evidence.

## How changes are verified

`just check` runs the local language and schema gates, regeneration and package/release reproducibility, and catalogue vector validation. CI also runs Swift conformance on Linux and macOS and reports the required `ci-success` aggregate. Use explicit cross-language cases when an ingress or signing change affects more than one binding.
