# Review schema and limits together

- Treat changes to `$id`, `required`, enum members, numeric bounds and nullability as wire-contract changes. Trace which decoders permit the input and which consumers read the affected fields.
- When a `*-limits.v1.json` file changes, match the limit used by each affected decoder before parsing to the corresponding conformance vectors. Check the exact bound and one-over case.
- For signed records, check that the changed schema still expresses the properties the framing and strict decoder expect. Use the hand-derived vectors to evaluate the expected bytes and rejection cases.
