import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("brew-command-telemetry-limits.v1.json");
const schema = read("brew-command-telemetry.v1.schema.json");
const valid = JSON.parse(
  readFileSync(new URL("../vectors/valid/brew-command-telemetry-v1.json", import.meta.url), "utf8"),
);
const truncated = JSON.parse(
  readFileSync(
    new URL("../vectors/valid/brew-command-telemetry-truncated-v1.json", import.meta.url),
    "utf8",
  ),
);
const invalid = read("../vectors/invalid/brew-command-telemetry-v1.json");
test("brew command telemetry v1 is closed and bounded", () => {
  const validate = new Ajv2020({ strict: true }).addFormat("date-time", true).compile(schema);
  assert.equal(validate(valid), true, JSON.stringify(validate.errors));
  assert.equal(validate(truncated), true, JSON.stringify(validate.errors));
  assert.equal(
    validate({
      ...valid,
      counters: Array.from({ length: limits.maximumCounterRecords + 1 }, () => valid.counters[0]),
    }),
    false,
  );
  // Window ordering and duration are arithmetic rules enforced by each strict
  // decoder; JSON Schema deliberately cannot express them.
  assert.equal(invalid.cases.length, 10);
  for (const item of invalid.cases) {
    const deferred = [
      "ended-not-after-started",
      "window-shorter-than-minimum",
      "window-longer-than-maximum",
      "too-many-counter-records",
    ].includes(item.name);
    assert.equal(validate(item.value), deferred, item.name);
  }
  assert.equal(schema.properties.counters.maxItems, limits.maximumCounterRecords);
});
