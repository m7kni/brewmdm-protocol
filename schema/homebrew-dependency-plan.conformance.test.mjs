import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const load = async (name) => JSON.parse(await readFile(new URL(name, import.meta.url), "utf8"));

// Catches input/report drift that would let the same containment operation or target have two spellings.
test("dependency-plan v3 tap vocabulary matches the containment report exactly", async () => {
  const [operations, targets, report] = await Promise.all([
    load("homebrew-dependency-plan.v1.json"),
    load("homebrew-dependency-plan.v3.json"),
    load("homebrew-containment-report.v1.schema.json"),
  ]);
  assert.deepEqual(operations.operations, report.properties.operation.enum);
  assert.deepEqual(targets.targetKinds, [
    ...report.$defs.reference.properties.kind.enum,
    report.$defs.target.oneOf[1].properties.kind.const,
  ]);
});
