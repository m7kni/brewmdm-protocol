import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (file) => JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
const schema = (name) => read(`${name}.schema.json`);
const policyV6 = schema("effective-policy.v6");
const policyV8 = schema("effective-policy.v8");
const reportV1 = schema("tap-trust-application-report.v1");
const limits = read("tap-trust-limits.v1.json");
const remoteLimits = read("tap-operation-limits.v1.json");
const fixture = read("../vectors/valid/managed-tap-trust-v1.json");
const ajv = new Ajv2020({ strict: true, allErrors: true })
  .addFormat("date-time", (value) => Number.isFinite(Date.parse(value)))
  .addFormat("uri", { type: "string", validate: (value) => URL.canParse(value) })
  .addFormat("uuid", new RegExp(schema("effective-policy.v4").$defs.uuid.pattern, "u"))
  .addSchema([
    schema("effective-policy.v4"),
    schema("custom-attributes.v1"),
    read("managed-script-limits.v1.json"),
    schema("managed-script.v1"),
    schema("managed-script.v2"),
    schema("effective-policy.v5"),
    policyV6,
    schema("operation.v1"),
    schema("tap-operation.v1"),
    limits,
    policyV8,
    reportV1,
  ]);
const acceptPolicy = ajv.getSchema(policyV8.$id);
const acceptReport = ajv.getSchema(reportV1.$id);

const samePair = (a, b) => a.identity === b.identity && a.remote === b.remote;
const orderedSet = (rows) =>
  rows.every(({ identity }, i) => i === 0 || rows[i - 1].identity < identity);

// Parsed-vector oracle, not a raw decoder, policy verifier or store readback test.
function acceptsBoundReport(report, policy, issuedIdentity) {
  if (!acceptReport(report) || !acceptPolicy(policy)) return false;
  if (
    report.instanceId !== policy.instanceId ||
    report.deviceId !== policy.deviceId ||
    report.policyIdentity.effectiveRevision !== policy.effectiveRevision ||
    report.policyIdentity.effectiveRevision !== issuedIdentity.effectiveRevision ||
    report.policyIdentity.authenticatedEnvelopeDigest !== issuedIdentity.authenticatedEnvelopeDigest
  )
    return false;
  const rows = report.appliedTaps ?? [];
  return (
    orderedSet(policy.payload.tapTrust) &&
    orderedSet(rows) &&
    rows.every((row) => policy.payload.tapTrust.some((entry) => samePair(row, entry)))
  );
}

test("v8 requires explicit trust withdrawal and cannot be read as v6 policy", () => {
  const { policy } = fixture;
  assert.equal(acceptPolicy(policy), true, JSON.stringify(acceptPolicy.errors));
  const withdrawal = { ...policy, payload: { ...policy.payload, tapTrust: [] } };
  assert.equal(acceptPolicy(withdrawal), true, JSON.stringify(acceptPolicy.errors));
  const legacy = structuredClone(policy);
  delete legacy.payload.tapTrust;
  assert.equal(acceptPolicy(legacy), false, "missing intent is not withdrawal");
  legacy.schemaId = policyV6.$id;
  legacy.protocolVersion = 6;
  legacy.payload.schemaRevision = "brewmdm.effective-policy/v6";
  const acceptLegacy = ajv.getSchema(policyV6.$id);
  assert.equal(acceptLegacy(legacy), true, JSON.stringify(acceptLegacy.errors));
  assert.equal(acceptLegacy(policy), false);
  assert.equal(acceptPolicy(legacy), false);
  const { adminSignedInUser } = read("../vectors/valid/managed-script-contexts-v2.json");
  const withScript = structuredClone(policy);
  withScript.payload.managedScripts = [adminSignedInUser];
  assert.equal(acceptPolicy(withScript), true, JSON.stringify(acceptPolicy.errors));
  delete adminSignedInUser.executionContext;
  assert.equal(acceptPolicy(withScript), false, "v8 still requires an explicit admin context");
  assert.equal(
    acceptPolicy({
      ...policy,
      payload: { ...policy.payload, allowedTaps: policy.payload.tapTrust },
    }),
    false,
  );

  const entry = policy.payload.tapTrust[1];
  for (const bad of [
    { identity: entry.identity, sources: entry.sources },
    { ...entry, remote: null },
    { ...entry, sources: [] },
    { ...entry, sources: [...entry.sources].reverse() },
    { ...entry, sources: ["allowed-policy", "allowed-policy"] },
    { ...entry, sources: ["inventory"] },
    { ...entry, extra: true },
  ]) {
    assert.equal(
      acceptPolicy({ ...policy, payload: { ...policy.payload, tapTrust: [bad] } }),
      false,
      JSON.stringify(bad),
    );
  }
});

test("managed report distinguishes empty readback from failure and binds the issued pair", () => {
  const { policy, report, issuedPolicyIdentity } = fixture;
  const check = (value, desired = policy) =>
    acceptsBoundReport(value, desired, issuedPolicyIdentity);
  assert.equal(check(report), true, JSON.stringify(acceptReport.errors));
  assert.equal(check({ ...report, appliedTaps: [] }), true);
  const unavailable = structuredClone(report);
  delete unavailable.appliedTaps;
  assert.equal(check(unavailable), false, "verified requires an explicit readback");
  unavailable.state = "unavailable";
  assert.equal(check(unavailable), true);
  assert.equal(check({ ...unavailable, appliedTaps: [] }), false);
  assert.equal(check({ ...report, state: "applied" }), false);
  assert.equal(check({ ...report, extra: true }), false);
  assert.equal(check({ ...report, deviceId: report.instanceId }), false);
  for (const policyIdentity of [
    { ...issuedPolicyIdentity, effectiveRevision: policy.effectiveRevision - 1 },
    { ...issuedPolicyIdentity, authenticatedEnvelopeDigest: policy.canonicalPayloadSha256 },
  ]) {
    const candidate = { ...report, policyIdentity };
    assert.equal(acceptReport(candidate), true);
    assert.equal(check(candidate), false, "a well-formed but different policy is not evidence");
  }

  const [extras, tools] = policy.payload.tapTrust;
  const wrongPair = { identity: tools.identity, remote: extras.remote };
  assert.equal(acceptReport({ ...report, appliedTaps: [wrongPair] }), true);
  assert.equal(check({ ...report, appliedTaps: [wrongPair] }), false);
  assert.equal(check(report, { ...policy, payload: { ...policy.payload, tapTrust: [] } }), false);
  assert.equal(
    check(report, { ...policy, payload: { ...policy.payload, tapTrust: [tools, extras] } }),
    false,
  );
  assert.equal(
    check(report, {
      ...policy,
      payload: { ...policy.payload, tapTrust: [tools, { ...tools, remote: extras.remote }] },
    }),
    false,
  );
  assert.equal(
    check({
      ...report,
      appliedTaps: [report.appliedTaps[0], { identity: extras.identity, remote: extras.remote }],
    }),
    false,
  );
});

test("the intent and report both apply manifest tap count and remote bounds", () => {
  const { policy, report } = fixture;
  const { maxItems } = limits.$defs.tapList;
  const root = "https://git.example/";
  const atRemoteLimit = root + "x".repeat(remoteLimits.gitRemoteURLUTF8Bytes - root.length);
  const set = Array.from({ length: maxItems + 1 }, (_, i) => ({
    identity: `example/tap-${i}`,
    remote: atRemoteLimit,
  }));
  const validateIntent = (rows) =>
    acceptPolicy({
      ...policy,
      payload: {
        ...policy.payload,
        tapTrust: rows.map((row) => ({ ...row, sources: ["allowed-policy"] })),
      },
    });
  const validateEvidence = (rows) => acceptReport({ ...report, appliedTaps: rows });
  for (const validate of [validateIntent, validateEvidence]) {
    assert.equal(validate(set.slice(0, maxItems)), true);
    assert.equal(validate(set), false);
    assert.equal(validate([{ ...set[0], remote: `${atRemoteLimit}x` }]), false);
    assert.equal(validate([set[0], set[0]]), false);
  }
});
