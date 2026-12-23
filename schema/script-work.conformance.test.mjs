import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("script-work-limits.v1.json");
const vectors = read("../vectors/script-work-v1.json");
// Conditional branches name members that their parent object declares.
const ajv = new Ajv2020({ strict: true, strictRequired: false, strictTypes: false });
const work = read("script-work.v1.schema.json");
const run = read("script-work-run.v1.schema.json");
for (const schema of [
  read("policy-trust-bootstrap.v2.schema.json"),
  work,
  run,
  read("script-work-status.v1.schema.json"),
  read("policy-root.v1.schema.json"),
])
  ajv.addSchema(schema);
const validators = {
  scriptWorkPayload: ajv.compile({ $ref: `${work.$id}#/$defs/scriptWorkPayload` }),
  scriptWorkRun: ajv.getSchema(run.$id),
  scriptWorkAttributeRun: ajv.getSchema(run.$id),
  scriptWorkNotStarted: ajv.getSchema(run.$id),
  scriptWorkSignalledRun: ajv.getSchema(run.$id),
  scriptWorkTimedOutRun: ajv.getSchema(run.$id),
  scriptWorkInterpreterUnavailableRun: ajv.getSchema(run.$id),
  scriptWorkStartFailedRun: ajv.getSchema(run.$id),
  scriptWorkStatus: ajv.getSchema("urn:brewmdm:protocol:script-work-status:v1"),
  scriptWorkStatusWithoutKey: ajv.getSchema("urn:brewmdm:protocol:script-work-status:v1"),
  policyRoot: ajv.getSchema("urn:brewmdm:protocol:policy-root:v1"),
};
const id = (index) => `90000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`;
const rows = ({ limit, plus }, make) =>
  Array.from({ length: limits[limit] + plus }, (_, index) => make(index));

function replacement(member, seed) {
  if (member.text) {
    const { limit, plus, unit, prefix = "" } = member.text;
    return prefix + unit.repeat(limits[limit] + plus - prefix.length);
  }
  if (member.number) return limits[member.number.limit] + member.number.plus;
  if (member.copies) {
    const row = seed.entries[member.copies.index];
    return rows(member.copies, (index) => ({ ...row, entryId: id(index) }));
  }
  if (member.parameters)
    return rows(member.parameters, (index) => ({ name: `PARAM_${index}`, value: "" }));
  if (member.waiting)
    return rows(member.waiting, (index) => ({ entryId: id(index), reason: "clock-behind" }));
  if (member.zeros) return rows(member.zeros, () => 0);
  return member.value;
}

test("script work structure accepts and refuses the shared members", () => {
  for (const [seed, value] of Object.entries(vectors.valid)) {
    assert.equal(
      validators[seed](value),
      true,
      `${seed}: ${ajv.errorsText(validators[seed].errors)}`,
    );
  }
  for (const member of vectors.members) {
    const seed = structuredClone(vectors.valid[member.seed]);
    const target = member.path.slice(0, -1).reduce((value, step) => value[step], seed);
    const value = replacement(member, seed);
    if (value === undefined) delete target[member.path.at(-1)];
    else target[member.path.at(-1)] = value;
    assert.equal(validators[member.seed](seed), member.schema, member.id);
    // A decoder may refuse what the structure allows, never the reverse.
    assert.ok(member.schema || !member.accept, member.id);
  }
});

// The shared vector for this is raw text, which the structure test does not read.
test("a body may not start with a byte order mark", () => {
  const seed = structuredClone(vectors.valid.scriptWorkPayload);
  seed.entries[0].body = "\ufeffecho ok";
  assert.equal(validators.scriptWorkPayload(seed), false);
  seed.entries[0].body = "echo \ufeff";
  assert.equal(validators.scriptWorkPayload(seed), true);
});

test("the envelope structure is closed", () => {
  const validate = ajv.getSchema(work.$id);
  const envelope = { schemaVersion: 1, payload: "e30", signature: vectors.envelopes[0].signature };
  assert.equal(validate(envelope), true);
  for (const change of [
    { schemaVersion: 2 },
    { payload: "e30=" },
    { signature: "AA" },
    { keyId: "x" },
  ])
    assert.equal(validate({ ...envelope, ...change }), false, JSON.stringify(change));
});
