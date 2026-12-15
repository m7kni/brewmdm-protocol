# Endpoint update resolve diagnostics

This batch freezes four bounded reasons for refusing an endpoint update resolve response.
It changes the protocol source and conformance fixtures only. No producer starts sending the
new values in this cut.

The endpoint log batch schema admits the four literals only on the existing `ERROR` record
from `daemon` with event `endpoint-update-poll-failed` and stage `resolve`:

| Cause | First failed check |
| --- | --- |
| `resolve-content-type` | Content type is not the required JSON media type |
| `resolve-content-encoding` | A content encoding is present |
| `resolve-cache-control` | Cache control is not `no-store` |
| `resolve-wire-contract` | The response fails strict decoding |

Use these causes only with an enabled, unexpired diagnostic stream. The class is set by the
receiver's configuration, not by a field in the batch. Before enabling emission, enforce this
class restriction at admission and again against the configuration held at commit. An audit
stream must not receive these causes. The existing `invalid-response` and dependency-edge
`invalid-report` causes remain valid. No header or body value, underlying error, identity,
additional detail field or new authority travels with a new cause. No bound, envelope field,
schema identifier, signing frame or digest rule changes. Command observation and retention
changes are separate.

## Upgrade readers before emission

An old strict reader can reject the entire batch when one record uses a new cause, including
any unrelated records in that batch. Upgrade all control-plane readers on the device origin,
including failover readers, and any strict clients of the bounded query vocabulary before a
writer emits these values. Keep compatible readers in place while new terms can still arrive.
If you cannot guarantee that reader floor, keep the existing projection. No handshake in this
contract reports that the reader is ready. Never rewrite or split an already signed batch to
retry it with different causes.
