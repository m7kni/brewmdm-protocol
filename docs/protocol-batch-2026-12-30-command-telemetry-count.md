# Protocol batch: command telemetry invocation count

Frozen 2026-12-30. This cut aligns the command telemetry v1 codecs with the existing JSON Schema bound so counts are exact across languages.

Each `counters[].invocationCount` is a positive integer no greater than `9007199254740991`, inclusive. `maximumInvocationCount` in `schema/brew-command-telemetry-limits.v1.json` supplies the binding limit and must agree with the schema. The strict codecs reject a count outside the range rather than changing it.

The record shape, field meaning and `brewmdm.brew-command-telemetry/v1` hash revision stay the same. This cut does not change collection, aggregation or consumer pins.
