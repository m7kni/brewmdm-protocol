import { describe, expect, it } from "vitest";
import invalid from "../../vectors/invalid/brew-command-telemetry-v1.json" with { type: "json" };
import maximumCount from "../../vectors/valid/brew-command-telemetry-maximum-count-v1.json" with {
  type: "json",
};
import valid from "../../vectors/valid/brew-command-telemetry-v1.json" with { type: "json" };
import truncated from "../../vectors/valid/brew-command-telemetry-truncated-v1.json" with {
  type: "json",
};
import {
  brewCommandTelemetryLimitsV1,
  brewSubcommandsV1,
  decodeBrewCommandTelemetryV1,
  encodeBrewCommandTelemetryV1,
  type BrewCommandTelemetryV1,
} from "../src/brew-command-telemetry.js";
describe("brew command telemetry v1", () => {
  it("round trips counters and keeps other text-free", () => {
    expect(
      decodeBrewCommandTelemetryV1(encodeBrewCommandTelemetryV1(valid as BrewCommandTelemetryV1)),
    ).toEqual(valid);
    expect(
      decodeBrewCommandTelemetryV1(
        encodeBrewCommandTelemetryV1(truncated as BrewCommandTelemetryV1),
      ),
    ).toEqual(truncated);
    expect(
      decodeBrewCommandTelemetryV1(
        encodeBrewCommandTelemetryV1(maximumCount as BrewCommandTelemetryV1),
      ),
    ).toEqual(maximumCount);
    expect([...brewSubcommandsV1]).toHaveLength(35);
    expect(valid.counters.find((counter) => counter.subcommand === "other")).toEqual({
      subcommand: "other",
      argumentShape: "flags-only",
      invocationCount: 1,
      lastRunAt: "2026-08-10T09:10:00Z",
    });
  });
  it("refuses every published invalid vector and over-limit counters", () => {
    expect(invalid.cases).toHaveLength(11);
    const tooMany = invalid.cases.find((item) => item.name === "too-many-counter-records");
    expect(tooMany?.value.counters).toHaveLength(
      brewCommandTelemetryLimitsV1.maximumCounterRecords + 1,
    );
    for (const item of invalid.cases)
      expect(
        () => decodeBrewCommandTelemetryV1(Buffer.from(JSON.stringify(item.value))),
        item.name,
      ).toThrow();
    expect(() =>
      decodeBrewCommandTelemetryV1(
        Buffer.from(
          JSON.stringify({
            ...valid,
            counters: Array.from(
              { length: brewCommandTelemetryLimitsV1.maximumCounterRecords + 1 },
              () => valid.counters[0],
            ),
          }),
        ),
      ),
    ).toThrow();
  });
  it("refuses duplicate keys and structural limits before JSON.parse can erase them", () => {
    const raw = JSON.stringify(valid).replace(
      '"truncated":false',
      '"truncated":false,"truncated":true',
    );
    expect(() => decodeBrewCommandTelemetryV1(Buffer.from(raw))).toThrow();
    const deep = `{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":false,"counters":[[[[]]]]}`;
    expect(() => decodeBrewCommandTelemetryV1(Buffer.from(deep))).toThrow();
  });
});
