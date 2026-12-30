# Protocol batch: endpoint log storage settings

Frozen 2026-12-30. This cut publishes defaults and bounds for control-plane settings that allocate
endpoint log storage and refused receipts at device and instance scope. The limits are server
configuration, not values an endpoint sends or applies.

## Settings contract

`schema/endpoint-log-stream-limits.v1.json` is the numeric source for all three generated bindings.
The four settings take whole integers. Both ends of each range are inclusive.

| Setting | Default | Permitted range | Unit |
| --- | ---: | --- | --- |
| `endpointLogStream.perDeviceStorageMiB` | 256 | 1 to 102399 | MiB |
| `endpointLogStream.perInstanceStorageMiB` | 10240 | 2 to 102400 | MiB |
| `endpointLogStream.perDeviceRefusedReceipts` | 256 | 1 to 102399 | receipts |
| `endpointLogStream.perInstanceRefusedReceipts` | 10240 | 2 to 102400 | receipts |

Each device value must be strictly below the corresponding instance value. Equality is invalid even
when both values fall within their own ranges. Receipt counts have their own bounds and are not
derived from storage settings.

`storageMiBBytes` defines one MiB as 1048576 bytes. The minimum device storage can hold a full
`batchBytes` batch. `perTenantStorageBytes` retains its existing value and contract; its value equals
the shipped instance storage default converted to bytes, not the configured instance setting.

## Wire and consumers

This cut changes the generated source fingerprint, not the schema IDs, message shapes, wire limits,
signed bytes or hash revisions. It adds no records and does not change receipt or replay semantics.

- **Control plane:** the intended reader of the new Go constants. Its settings and admission code
  apply the ranges, strict ordering and byte conversion. Prove that wiring against the pinned source
  revision through the settings and batch-ingress entry points, not by compilation alone.
- **macOS agent, Linux agent and agent core:** no change to the limits or messages they consume.
  The server settings are not part of endpoint configuration or upload behaviour.
- **Swift and TypeScript bindings:** expose the same constants as Go. The console uses the control
  plane's settings metadata rather than applying the generated constants itself.

No consumer pins, tag or version change in this cut. Admission, settings persistence and console
integration belong to the control plane.
