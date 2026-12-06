import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (relative) => JSON.parse(readFileSync(new URL(relative, import.meta.url), "utf8"));

test("signed policy schema admits only closed non-root script authority", () => {
  const validate = new Ajv2020({ strict: true }).compile(read("./effective-policy.v4.schema.json"));
  const [{ bundle }] = read("../vectors/valid/effective-policy-v4.json").cases;
  const script = {
    scriptId: "10000000-0000-4000-8000-000000000001",
    revisionId: "10000000-0000-4000-8000-000000000002",
    source: "# synthetic inert source",
    runAs: "daemon-non-root",
    schedule: { kind: "once" },
    limits: { timeoutMillis: 1000, outputBytes: 64 },
    redactOutputKeys: [],
  };
  const withScript = (entry) => ({
    ...bundle,
    payload: { ...bundle.payload, adminScripts: [entry] },
  });
  assert.equal(validate(withScript(script)), true, JSON.stringify(validate.errors));
  assert.equal(validate(withScript({ ...script, runAs: "root" })), false);
  assert.equal(validate(withScript({ ...script, uid: 0 })), false);
  assert.equal(
    validate(withScript({ ...script, schedule: { kind: "once", intervalSeconds: 60 } })),
    false,
  );
});
