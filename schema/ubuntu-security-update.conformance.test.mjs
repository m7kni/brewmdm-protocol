import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("ubuntu-security-update-limits.v1.json");
const vectors = read("../vectors/ubuntu-security-update-v1.json");
const ajv = new Ajv2020({ strict: true, strictRequired: false, strictTypes: false });
const request = read("ubuntu-security-update-request.v1.schema.json");
const status = read("ubuntu-security-update-status.v1.schema.json");
const result = read("ubuntu-security-update-result.v1.schema.json");
for (const schema of [request, result, status]) ajv.addSchema(schema);

const validators = {
  requestPayload: ajv.compile({ $ref: `${request.$id}#/$defs/ubuntuSecurityUpdatePayload` }),
  statusComplete: ajv.getSchema(status.$id),
  statusStale: ajv.getSchema(status.$id),
  statusUnavailable: ajv.getSchema(status.$id),
  statusEmptyComplete: ajv.getSchema(status.$id),
  resultSucceeded: ajv.getSchema(result.$id),
  resultAlreadyInstalled: ajv.getSchema(result.$id),
  resultRefused: ajv.getSchema(result.$id),
  resultUnavailable: ajv.getSchema(result.$id),
  resultFailed: ajv.getSchema(result.$id),
  resultOutcomeUnknown: ajv.getSchema(result.$id),
};

const pad4 = (index) => String(index).padStart(4, "0");
const rows = ({ limit, plus }, make) =>
  Array.from({ length: limits[limit] + plus }, (_, index) => make(index));

function replacement(member, seed) {
  if (member.text) {
    const { limit, plus, unit, prefix = "" } = member.text;
    return prefix + unit.repeat(limits[limit] + plus - prefix.length);
  }
  if (member.number) return limits[member.number.limit] + member.number.plus;
  if (member.planPackages) {
    const base = seed.packages[0];
    return rows(member.planPackages, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}`,
      architecture: "amd64",
    }));
  }
  if (member.statusUpdates) {
    const base = seed.assessment.updates[2];
    return rows(member.statusUpdates, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}`,
      architecture: "amd64",
      requiredUpgrades: [],
    }));
  }
  if (member.statusRequiredUpgrades) {
    const base = seed.assessment.updates[2];
    const deps = rows(member.statusRequiredUpgrades, (index) => ({
      ...base,
      name: `dep-${pad4(index)}`,
      architecture: "amd64",
      requiredUpgrades: [],
    }));
    const root = {
      ...base,
      name: "aaa-root",
      architecture: "amd64",
      requiredUpgrades: deps.map(({ name, architecture }) => ({ name, architecture })),
    };
    return [root, ...deps];
  }
  if (member.resultPackages) {
    const base = seed.packages[0];
    return rows(member.resultPackages, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}`,
      architecture: "amd64",
    }));
  }
  if (member.resultPackagesWorstCase) {
    const base = seed.packages[0];
    const arch = "a".repeat(limits.packageArchitectureUtf8Bytes);
    const installed = "1".repeat(limits.packageVersionUtf8Bytes);
    const candidate = "2".repeat(limits.packageVersionUtf8Bytes);
    const namePad = "a".repeat(limits.packageNameUtf8Bytes - 9);
    return rows(member.resultPackagesWorstCase, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}-${namePad}`,
      architecture: arch,
      expectedInstalled: installed,
      expectedCandidate: candidate,
      observedBefore: installed,
      observedAfter: candidate,
      status: "upgraded",
    }));
  }
  return member.value;
}

test("ubuntu security update schemas accept and refuse shared member cases", () => {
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
    // A strict decoder may refuse what the structural schema allows, never the reverse.
    assert.ok(member.schema || !member.accept, member.id);
  }
});

test("ubuntu security update envelope schema is closed", () => {
  const validate = ajv.getSchema(request.$id);
  const envelope = {
    schemaVersion: 1,
    payload: "e30",
    signature: vectors.envelopes[0].signature,
  };
  assert.equal(validate(envelope), true);
  for (const change of [
    { schemaVersion: 2 },
    { payload: "e30=" },
    { signature: "AA" },
    { extra: true },
  ]) {
    assert.equal(validate({ ...envelope, ...change }), false, JSON.stringify(change));
  }
});
