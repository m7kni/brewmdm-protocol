# Managed script execution contexts

This cut adds a signed context choice for administrator scripts. It adds no runner, route, signing purpose or privilege path. The [v5 contract](protocol-batch-2026-12-06-managed-scripts.md) still describes the inherited scheduling, trust, limits and evidence rules. Its non-root-only wire revision remains unchanged.

## Signed context

Effective policy v6 keeps the v5 envelope layout and policy sections. The schema ID, protocol version frame and payload revision advance together; the existing digest and signature bind the exact `managedScripts` list. Only send v6 to a device with authenticated `managed-scripts-reader/v2` support, including when the list is absent. A v5 reader or v1 capability cannot authorise v6. This cut does not implement capability negotiation.

The publisher materialises `coordinator-root` as the default for an Owner's administrator script unless the Owner selects `signed-in-user`. Both values are explicit in the signed v2 entry. A reader never fills in a missing context or changes one after verification. Changing context requires a new script revision, just like changing the body. Do not reuse effective revisions for the same device across wire versions.

`coordinator-root` authorises root only through the existing containment coordinator, with the signed timeout and output cap and with audit. If that route is unavailable, report `containment-unavailable`. The signing-only helper, the companion and new services cannot execute scripts. `signed-in-user` means the current interactive non-root user at run time. If there is no eligible user, report `not-authorised`; never fall back to root, the service account or another session. The wire record takes no UID, account, helper, host, path, environment or argument override. The existing non-root service account remains the only context for scripts whose purpose is custom attribute collection. A refusal is evidence, not permission to try another context.

## Bounded evidence and standalone values

The existing `managed-script-result.v1.schema.json` and `managed-script-limits.v1.json` apply unchanged. Bind a result to the authenticated instance and device, then to the exact issued effective revision, script ID, script revision and purpose before interpreting outcome or output. The signed entry and manifest together cap each stream in UTF-8 bytes. Enforce the ingress budget and the purpose-specific manifest limits on the received record. Report duration as observed elapsed time within the manifest bound; a timeout controls execution, not whether teardown time can be reported. A result retry keeps the same run ID.

Mask secret values by key before publishing either captured stream or a derived attribute. Cap output after masking. Do not publish raw copies or use unmasked text as an attribute source. Conformance can refuse raw-output fields and test lengths; it cannot prove the producer applied masking to arbitrary text.

A successful, complete attribute result supplies only its typed scalar to the existing standalone custom attribute values record. Accept it for publication only while the issued policy revision is current, its script revision is still authorised for that attribute, and the currently delivered definition matches its ID and type. Keep late results as evidence, never as newer values. An absent, refused, failed, stale or malformed result does not supply a value. Standalone `null` still means unknown, not an empty string, zero or false. The values record carries no script, execution context, result or trust metadata. Attribute values stay data and never become commands, paths, identifiers or authority.

## Cut boundary

No numeric bounds are introduced. Keep the v5 policy, v1 managed script and result, and standalone definitions and values unchanged. Go, Swift and TypeScript standalone decoders retain their existing contract. The new policy schemas and vectors are in the revision-pinned source archive; this cut adds no SDK reader or package exports. Control-plane and macOS must repin after this cut merges and separately prove the publisher default, authenticated negotiation, decoder, coordinator routing, masking and attribute ingestion. Agent core and Linux do not gain script execution or advertise the capability. No downstream repin, runtime change or device proof is included here.
