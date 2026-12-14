# Custom attribute observations from managed Macs

A script-backed attribute uses the existing [`managed-script-result:v1`](https://github.com/m7kni/brewmdm-protocol/blob/main/schema/managed-script-result.v1.schema.json) record on the authenticated device channel. This batch freezes how to read the record as an inventory attempt. It changes no wire record, hash revision, canonical bytes, signing purpose or reader capability. The standalone custom attribute definition and value channels are unchanged. A standalone `null` is unknown, not a report that a script failed. Report a script-backed attempt once through the result channel, not as a second write through the standalone values channel.

## Bind the attempt before reading it

Strictly decode the original result bytes. Bind the instance and device to the authenticated request. Match the exact currently issued effective-policy v6 revision, script ID, script revision and `purpose: attribute` to the signed entry. Its attribute definition ID and type must both match the current definition. A result that names an earlier policy, a replaced or withdrawn script, or a mismatched definition cannot update the current observation or mark it stale. An administrator script result can never supply an attribute attempt. A receiver may keep previously authorised, late results as historical evidence without promoting them to current state.

Use the signed entry to identify the definition even when there is no value. The run's `startedAt` is the observation time in Unix seconds, for success and failure alike. It is the start of the attempt, not the time the server ingests it and not a time extracted from the scalar. `durationMilliseconds` is separate elapsed time. A refusal uses the time of the attempted start. A retry retains the original `runId`, timestamp and evidence.

## Read a value or a failure

A value requires a zero exit and both streams present and untruncated. Take the non-null JSON scalar from `attribute.value`, not from re-parsing captured output on the server. Typed `false`, zero and the empty string are values. A `date-time` scalar is a UTC calendar timestamp to whole seconds; it does not replace `startedAt`. Script values remain inert. Neither the scalar nor the streams can become paths, commands, identifiers or inputs to trust, admission or authorisation. The producer uses only the eligible masked output, not a raw copy.

A current attempt with no value supplies one closed failure code. Read the table in order. A terminal failure takes precedence over truncation, but the evidence record retains the truncation flags and the detailed outcome. No output, free-form error text or script body is part of the inventory attempt.

| Result evidence | Failure code |
| --- | --- |
| `refused` | `refused-` followed by the schema's closed refusal reason |
| `signalled`, `timed-out`, `cancelled` or `output-unavailable` | The outcome kind |
| `exited` with non-zero exit code | `exited-nonzero` |
| `exited` with zero exit code, either stream truncated | `truncated` |
| Complete zero exit with `attribute.unavailableReason` | `unparseable` or `dropped-for-size` |
| Complete zero exit with `attribute` omitted | `output-unavailable` |

An absent, invalid, unauthenticated or late result is not a failed current attempt. Only a newly accepted current attempt changes inventory state. A success replaces the value and its observation time and clears the error. A failure sets the last attempt time and error and retains the last good value and its original observation time, marked stale. If there was no good value, the value is unknown. A stale value can be displayed as historical evidence, but is not a current value for groups, reports or profile variables. The receiver checks current script and definition state and attempt ordering when it writes; duplicate or older attempts cannot undo newer state. The device never sends `stale` or `lastError` fields.

## Bounds and consumers

Reuse the [managed-script limits manifest](https://github.com/m7kni/brewmdm-protocol/blob/main/schema/managed-script-limits.v1.json), the signed per-stream cap and the existing safe integer and strict JSON rules. This batch adds no bounds. Keep enforcing the UTF-8 byte limits and the ingress budget on original bytes. The Go projection reuses the v6 result binding rules. Do not treat a later policy revision's envelope as v6. The projection does not authenticate the request, establish that a policy is current, check clock skew or update storage.

The control plane uses the Go projection at ingest, then applies the existing storage and stale-value rules atomically. The macOS agent uses the existing Swift result encoder to attach a typed scalar or unavailability evidence and sends the original attempt time. Both must exercise the authorised policy and result exchange after repinning; compilation alone does not prove that either reads the field. Neither Agent Core nor Linux gains a reader or a result producer from this batch.
