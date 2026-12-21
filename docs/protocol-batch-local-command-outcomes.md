# Local package command outcomes

Local and scheduled work share the endpoint containment terminal event. The receiver must not infer a
local command from that event or its disposition alone. This batch adds the optional OTLP attribute
`brewmdm.local-command` to the signed endpoint log batch. Its closed values are `update`,
`upgrade-all`, `upgrade`, `install` and `uninstall`.

Only an `INFO` record from `containment` for `containment-terminal` may carry it, immediately after
`brewmdm.disposition`. A fleet refusal carries `brewmdm.stage=admission` before `denied`. An empty
upgrade carries `completed` with `upgrade-all` and no stage. Other local dispositions are the
closed set in `schema/endpoint-log-batch.v1.schema.json` and have no stage. There is no cause or
additional attribute on these tuples. `report-pending` is not success. Without this attribute the
existing record shapes and diagnostic handling are unchanged.

The extra attribute is covered by the existing uncompressed payload digest. The schema identifier,
protocol version, signing frame, digest rules and all limits stay the same. The field carries no
arguments, package names, output, user identity or authority to execute anything.

Upgrade the control-plane reader before enabling agent emission. The server checks the tuple after
strict decoding and treats the authenticated endpoint as the reporting actor. The audit projection
belongs in the accepted-batch transaction after replay and authority checks. Local command audit is
independent of temporary diagnostic streaming; the endpoint does not claim the retention class.
Do not split, rewrite or re-sign a previously submitted batch to make it readable on an older server.

The macOS agent is the producer. The control plane is the accepting reader. Other agents need no
new producer behaviour, and TypeScript consumers have only the generated vocabulary in this cut.
No consumer pin or release changes as part of the wire contract.
