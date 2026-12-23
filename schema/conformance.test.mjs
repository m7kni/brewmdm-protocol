import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const paths = {
  contentSchema: resolve(root, "schema/homebrew-inventory-content.v1.schema.json"),
  metadataSchema: resolve(root, "schema/homebrew-inventory-metadata.v1.schema.json"),
  snapshotSchema: resolve(root, "schema/homebrew-inventory-snapshot.v1.schema.json"),
  contentV2Schema: resolve(root, "schema/homebrew-inventory-content.v2.schema.json"),
  snapshotV2Schema: resolve(root, "schema/homebrew-inventory-snapshot.v2.schema.json"),
  limits: resolve(root, "schema/protocol-limits.v1.json"),
  golden: resolve(root, "vectors/valid/homebrew-inventory-v1.json"),
  goldenV2: resolve(root, "vectors/valid/homebrew-inventory-v2.json"),
  availability: resolve(root, "vectors/valid/homebrew-catalogue-availability-v2.json"),
  invalid: resolve(root, "vectors/invalid/manifest.json"),
  deviceEnrollmentSchema: resolve(root, "schema/device-enrollment.v1.schema.json"),
  deviceAuthenticationSchema: resolve(root, "schema/device-authentication.v1.schema.json"),
  deviceAuthenticationLimits: resolve(root, "schema/device-authentication-limits.v1.json"),
  deviceAuthenticationInvalid: resolve(root, "vectors/invalid/device-authentication-v1.json"),
};

function readJson(path) {
  assert.equal(existsSync(path), true, `required protocol source is missing: ${path}`);
  return JSON.parse(readFileSync(path, "utf8"));
}

function loadSources() {
  return {
    contentSchema: readJson(paths.contentSchema),
    metadataSchema: readJson(paths.metadataSchema),
    snapshotSchema: readJson(paths.snapshotSchema),
    limits: readJson(paths.limits),
    golden: readJson(paths.golden),
    invalid: readJson(paths.invalid),
  };
}

function validators(sources) {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  ajv.addSchema(sources.contentSchema);
  ajv.addSchema(sources.metadataSchema);
  ajv.addSchema(sources.snapshotSchema);
  return {
    content: ajv.getSchema(sources.contentSchema.$id),
    metadata: ajv.getSchema(sources.metadataSchema.$id),
    snapshot: ajv.getSchema(sources.snapshotSchema.$id),
  };
}

function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value).sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
  return `{${entries
    .map(([key, child]) => `${JSON.stringify(key)}:${canonicalJson(child)}`)
    .join(",")}}`;
}

function containsUnpairedSurrogate(value) {
  if (typeof value === "string") {
    for (let index = 0; index < value.length; index += 1) {
      const unit = value.charCodeAt(index);
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const next = value.charCodeAt(index + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
        index += 1;
      } else if (unit >= 0xdc00 && unit <= 0xdfff) {
        return true;
      }
    }
    return false;
  }
  if (Array.isArray(value)) return value.some(containsUnpairedSurrogate);
  if (value !== null && typeof value === "object") {
    return Object.entries(value).some(
      ([key, child]) => containsUnpairedSurrogate(key) || containsUnpairedSurrogate(child),
    );
  }
  return false;
}

function unescapePointerToken(token) {
  return token.replaceAll("~1", "/").replaceAll("~0", "~");
}

function patchedDocument(golden, source) {
  const value = structuredClone(golden[source.base]);
  for (const operation of source.operations) {
    const tokens = operation.path
      .split("/")
      .slice(1)
      .map((token) => unescapePointerToken(token));
    const key = tokens.pop();
    assert.notEqual(key, undefined);
    let parent = value;
    for (const token of tokens) parent = parent[token];
    if (operation.op === "remove") {
      if (Array.isArray(parent)) parent.splice(Number(key), 1);
      else delete parent[key];
    } else {
      parent[key] = structuredClone(operation.value);
    }
  }
  return value;
}

function generatedValue(golden, source) {
  if (source.recipe === "repeat-string-at-pointer") {
    return patchedDocument(golden, {
      base: source.base,
      operations: [{ op: "replace", path: source.path, value: source.text.repeat(source.count) }],
    });
  }
  if (source.recipe === "indexed-casks") {
    const content = structuredClone(golden.content);
    const template = content.casks[0];
    content.formulae = [];
    content.casks = Array.from({ length: source.count }, (_, index) => ({
      ...template,
      identity: {
        ...template.identity,
        token: `cask-${index.toString().padStart(5, "0")}`,
      },
    }));
    return content;
  }
  if (source.recipe === "indexed-installed-versions") {
    const content = structuredClone(golden.content);
    const template = content.formulae[0];
    content.casks = [];
    content.formulae = Array.from({ length: source.formulaCount }, (_, formulaIndex) => ({
      ...template,
      identity: {
        ...template.identity,
        token: `formula-${formulaIndex.toString().padStart(5, "0")}`,
      },
      linkedVersion: null,
      installed: Array.from({ length: source.versionsPerFormula }, (_, versionIndex) => ({
        version: `version-${versionIndex.toString().padStart(5, "0")}`,
        installedOnRequest: false,
      })),
    }));
    return content;
  }
  if (source.recipe === "installed-version-total") {
    const content = structuredClone(golden.content);
    const template = content.formulae[0];
    content.casks = [];
    content.formulae = Array.from({ length: source.fullFormulae + 1 }, (_, formulaIndex) => {
      const count =
        formulaIndex < source.fullFormulae
          ? source.versionsPerFullFormula
          : source.finalFormulaVersions;
      return {
        ...template,
        identity: {
          ...template.identity,
          token: `formula-${formulaIndex.toString().padStart(5, "0")}`,
        },
        linkedVersion: null,
        installed: Array.from({ length: count }, (_, versionIndex) => ({
          version: `version-${versionIndex.toString().padStart(5, "0")}`,
          installedOnRequest: false,
        })),
      };
    });
    return content;
  }
  if (source.recipe === "oversize-canonical-casks") {
    const content = structuredClone(golden.content);
    const template = content.casks[0];
    content.formulae = [];
    content.casks = Array.from({ length: source.caskCount }, (_, index) => ({
      ...template,
      identity: {
        ...template.identity,
        token: `cask-${index.toString().padStart(5, "0")}`,
      },
      installedVersion: source.installedVersionText.repeat(source.installedVersionBytes),
    }));
    return content;
  }
  assert.fail(`unknown generated value recipe: ${source.recipe}`);
}

function vectorValue(golden, source) {
  if (source.kind === "patched") return patchedDocument(golden, source);
  if (source.kind === "generated-value") return generatedValue(golden, source);
  assert.fail(`source kind does not produce a JSON data model: ${source.kind}`);
}

function generatedText(source, golden) {
  if (source.recipe === "pad-json-to-encoded-bytes") {
    const base = canonicalJson(golden[source.base]);
    assert.ok(Buffer.byteLength(base) <= source.encodedBytes);
    return base + " ".repeat(source.encodedBytes - Buffer.byteLength(base));
  }
  if (source.recipe === "nested-arrays") {
    return `${"[".repeat(source.depth)}null${"]".repeat(source.depth)}`;
  }
  if (source.recipe === "flat-null-array") {
    return `[${new Array(source.scalarNodes).fill("null").join(",")}]`;
  }
  assert.fail(`unknown generated text recipe: ${source.recipe}`);
}

test("the complete language-neutral schema and vector source exists", () => {
  for (const path of Object.values(paths)) {
    assert.equal(existsSync(path), true, `required protocol source is missing: ${path}`);
  }
});

test("inventory v2 freezes the additive content, outdated, and generated limit seam", () => {
  const content = readJson(paths.contentV2Schema);
  const snapshot = readJson(paths.snapshotV2Schema);
  const limits = readJson(paths.limits);
  const golden = readJson(paths.goldenV2);
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  ajv.addSchema(readJson(paths.contentSchema));
  ajv.addSchema(readJson(paths.metadataSchema));
  ajv.addSchema(content);
  const validateSnapshot = ajv.compile(snapshot);

  assert.equal(content.$id, "urn:brewmdm:protocol:homebrew-inventory-content:v2");
  assert.equal(snapshot.$id, "urn:brewmdm:protocol:homebrew-inventory-snapshot:v2");
  assert.equal(typeof limits.futureSkewSeconds, "number");
  assert.equal(typeof limits.ingressBytes.snapshotV2, "number");
  assert.equal(validateSnapshot(golden.snapshot), true, JSON.stringify(validateSnapshot.errors));
  assert.equal(canonicalJson(golden.content), golden.canonicalContent);
  assert.equal(
    createHash("sha256").update(golden.canonicalContent).digest("base64url"),
    golden.sha256Base64url,
  );
  assert.equal(golden.snapshot.contentHash, golden.sha256Base64url);
  assert.deepEqual(snapshot.$defs.endpointUpdateVariant.enum, ["test", "production"]);
  assert.equal(golden.snapshot.endpointUpdateVariant, "test");
  assert.equal(
    canonicalJson({ ...golden.snapshot, endpointUpdateVariant: "production" }.content),
    golden.canonicalContent,
  );
});

test("the content v2 schema accepts a bottle tag only where the platform can pour it", () => {
  const { content } = readJson(paths.goldenV2);
  const vector = readJson(paths.availability);
  const { bottleTagAsciiBytes } = readJson(paths.limits);
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  ajv.addSchema(readJson(paths.contentSchema));
  const validate = ajv.compile(readJson(paths.contentV2Schema));

  assert.ok(vector.bottleTagCases.length > 0);
  for (const { id, valid, refusedBy, availability } of vector.bottleTagCases) {
    const entry = { ...vector.captures[0].entries[0], availability };
    assert.equal(
      validate({ ...content, catalogueMetadata: [entry] }),
      refusedBy !== "schema",
      `${id}: ${JSON.stringify(validate.errors)}`,
    );
    const fitsLimit = Buffer.byteLength(availability.bottleTag ?? "") <= bottleTagAsciiBytes;
    assert.equal(fitsLimit, refusedBy !== "limits", id);
    assert.equal(valid, refusedBy === undefined, id);
  }
});

test("the v1 device enrollment and authentication schemas freeze bounded closed messages", () => {
  const enrollment = readJson(paths.deviceEnrollmentSchema);
  const authentication = readJson(paths.deviceAuthenticationSchema);
  const limits = readJson(paths.deviceAuthenticationLimits);
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validateEnrollment = ajv.compile(enrollment);
  const validateAuthentication = ajv.compile(authentication);

  assert.equal(enrollment.$id, "urn:brewmdm:protocol:device-enrollment:v1");
  assert.equal(authentication.$id, "urn:brewmdm:protocol:device-authentication:v1");
  assert.deepEqual(limits, {
    formatVersion: 1,
    deviceNameUtf8Bytes: 128,
    placementUtf8Bytes: 256,
    verificationUriUtf8Bytes: 2048,
    registeredRouteUtf8Bytes: 128,
    methodAsciiBytes: 16,
    publicKeyBytes: 65,
    signatureBytes: 64,
    credentialBytes: 32,
    challengeBytes: 32,
    digestBytes: 32,
    locatorCodeCharacters: 8,
    unsignedRequestBodyBytes: 65536,
    enrollmentIngressBytes: 16384,
    authenticationIngressBytes: 8192,
    nestingDepth: 8,
    aggregateJsonNodes: 4096,
  });

  const publicKey =
    "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW" + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
  const challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  const signature =
    "VR2mUo8IYDKk4TMEHvIgxEqI-CQukXsIrftWftQMQe8" + "6tqBMXz8InfGOvrW34kveywqN3aTi4nnfqlbwcT1E1A";
  const digest = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
  const uuid = "00112233-4455-6677-8899-aabbccddeeff";

  assert.equal(
    validateEnrollment({
      messageType: "interactive-claim-initiation",
      protocolVersion: 1,
      proposedDeviceName: "Studio Mac mini",
      proposedPlacement: "lab/studio",
      publicKey,
    }),
    true,
    JSON.stringify(validateEnrollment.errors),
  );
  assert.equal(
    validateAuthentication({
      messageType: "proof-submission",
      protocolVersion: 1,
      challengeId: uuid,
      deviceId: "10213243-5465-7687-98a9-bacbdcedfe0f",
      keyId: "ffeeddcc-bbaa-9988-7766-554433221100",
      signature,
      bodyDigest: digest,
    }),
    true,
    JSON.stringify(validateAuthentication.errors),
  );

  assert.equal(validateEnrollment({}), false);
  assert.equal(
    validateEnrollment({
      messageType: "interactive-claim-initiation",
      protocolVersion: 1,
      proposedDeviceName: "Studio",
      proposedPlacement: null,
      publicKey: `${publicKey}=`,
    }),
    false,
  );
  const authenticationChallenge = {
    messageType: "proof-challenge",
    protocolVersion: 1,
    proofKind: "device-session",
    challenge,
    challengeId: uuid,
    deviceId: "10213243-5465-7687-98a9-bacbdcedfe0f",
    keyId: "ffeeddcc-bbaa-9988-7766-554433221100",
    method: "POST",
    registeredRoute: "/agent/v1/authentication/session",
    issuedAt: 1785753600,
    expiresAt: 1785753900,
    bodyDigest: digest,
  };
  assert.equal(validateAuthentication(authenticationChallenge), true);
  assert.equal(
    validateAuthentication({
      ...authenticationChallenge,
      proofKind: "enrollment-key-possession",
    }),
    false,
  );
  assert.equal(validateAuthentication({ ...authenticationChallenge, method: "PUT" }), false);
  assert.equal(validateAuthentication({ ...authenticationChallenge, registeredRoute: "/" }), false);
  assert.equal(
    validateAuthentication({
      messageType: "proof-challenge",
      protocolVersion: 1,
      proofKind: "device-session",
      challenge,
      challengeId: uuid,
      deviceId: uuid,
      keyId: uuid,
      method: "post",
      registeredRoute: "/agent/v1/authentication/session",
      issuedAt: 1785753600,
      expiresAt: 1785753900,
      bodyDigest: digest,
    }),
    false,
  );

  const enrollmentChallenge = {
    protocolVersion: 1,
    claimId: uuid,
    proofKind: "enrollment-key-possession",
    challenge,
    challengeId: uuid,
    deviceId: "10213243-5465-7687-98a9-bacbdcedfe0f",
    keyId: "ffeeddcc-bbaa-9988-7766-554433221100",
    method: "POST",
    registeredRoute: "/agent/v1/enrollment/complete",
    issuedAt: 1785753600,
    challengeExpiresAt: 1785753900,
    bodyDigest: digest,
  };
  assert.equal(
    validateEnrollment({
      messageType: "interactive-claim-created",
      ...enrollmentChallenge,
      claimSecret: challenge,
      locatorCode: "01ABCDEFG".slice(0, 8),
      verificationUri: "https://brewmdm.example/claim/01ABCDEF",
      expiresAt: 1785754200,
    }),
    true,
    JSON.stringify(validateEnrollment.errors),
  );
  assert.equal(
    validateEnrollment({
      messageType: "claim-consumption-challenge",
      ...enrollmentChallenge,
    }),
    true,
    JSON.stringify(validateEnrollment.errors),
  );
  assert.equal(
    validateEnrollment({
      messageType: "claim-consumption-challenge",
      ...enrollmentChallenge,
      registeredRoute: "/agent/v1/authentication/session",
    }),
    false,
  );

  const verificationUriCases = readJson(paths.deviceAuthenticationInvalid).cases.filter(
    ({ operation }) => operation === "reject-verification-uri",
  );
  assert.deepEqual(
    verificationUriCases.map(({ id }) => id),
    ["verification-uri-bare-scheme", "verification-uri-ascii-space"],
  );
  for (const { id, value } of verificationUriCases) {
    assert.equal(
      validateEnrollment({
        messageType: "interactive-claim-created",
        ...enrollmentChallenge,
        claimSecret: challenge,
        locatorCode: "01ABCDEF",
        verificationUri: value,
        expiresAt: 1785754200,
      }),
      false,
      id,
    );
  }
});

test("the three strict schemas compile through the Ajv 2020-12 entrypoint", () => {
  const sources = loadSources();
  assert.deepEqual(
    [sources.contentSchema.$id, sources.metadataSchema.$id, sources.snapshotSchema.$id],
    [
      "urn:brewmdm:protocol:homebrew-inventory-content:v1",
      "urn:brewmdm:protocol:homebrew-inventory-metadata:v1",
      "urn:brewmdm:protocol:homebrew-inventory-snapshot:v1",
    ],
  );
  for (const schema of [sources.contentSchema, sources.metadataSchema, sources.snapshotSchema]) {
    assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
  }
  const compiled = validators(sources);
  assert.equal(typeof compiled.content, "function");
  assert.equal(typeof compiled.metadata, "function");
  assert.equal(typeof compiled.snapshot, "function");
});

test("the protocol limits remain exact language-neutral data", () => {
  const { limits } = loadSources();
  const { futureSkewSeconds, ingressBytes, ...v1Limits } = limits;
  const { snapshotV2, ...v1IngressBytes } = ingressBytes;
  assert.deepEqual(Object.keys(v1Limits).sort(), [
    "aggregateJsonNodes",
    "bottleTagAsciiBytes",
    "canonicalContentBytes",
    "formatVersion",
    "installedVersionRecords",
    "installedVersionsPerFormula",
    "licenseExpressionUtf8Bytes",
    "nestingDepth",
    "packageRecords",
    "stringUtf8Bytes",
  ]);
  assert.deepEqual(Object.keys(v1IngressBytes).sort(), ["content", "metadata", "snapshot"]);
  for (const generatedLimit of [
    ...Object.values(v1Limits),
    ...Object.values(v1IngressBytes),
    futureSkewSeconds,
    snapshotV2,
  ]) {
    assert.equal(Number.isSafeInteger(generatedLimit), true);
    assert.equal(generatedLimit > 0, true);
  }
});

test("the real 340-byte krb5 expression projects as bounded per-record truncation", () => {
  const vector = JSON.parse(
    readFileSync(
      resolve(root, "vectors/valid/homebrew-inventory-license-truncation-v1.json"),
      "utf8",
    ),
  );
  const { limits, contentSchema } = loadSources();
  assert.equal(Buffer.byteLength(vector.sourceFormula.license, "utf8"), 340);
  assert.equal(vector.sourceFormula.licenseUtf8Bytes, 340);
  assert.equal(
    Buffer.byteLength(vector.sourceFormula.license, "utf8") > limits.licenseExpressionUtf8Bytes,
    true,
  );
  const content = {
    hashRevision: contentSchema.properties.hashRevision.const,
    sourceFormat: contentSchema.properties.sourceFormat.const,
    formulae: [vector.projectedFormula],
    casks: [],
  };
  const validate = validators(loadSources()).content;
  assert.equal(validate(content), true, JSON.stringify(validate.errors));
  assert.equal(
    validate({ ...content, formulae: [{ ...vector.projectedFormula, licenseTruncated: false }] }),
    true,
  );
  assert.equal(
    validate({
      ...content,
      formulae: [
        {
          ...vector.projectedFormula,
          license: vector.sourceFormula.license,
          licenseTruncated: false,
        },
      ],
    }),
    true,
  );
  assert.equal(
    validate({
      ...content,
      formulae: [{ ...vector.projectedFormula, license: "MIT", licenseTruncated: true }],
    }),
    false,
  );
});

test("the golden data validates and fixes independently stored canonical bytes and digest", () => {
  const sources = loadSources();
  const validate = validators(sources);
  assert.equal(
    validate.content(sources.golden.content),
    true,
    JSON.stringify(validate.content.errors),
  );
  assert.equal(
    validate.metadata(sources.golden.metadata),
    true,
    JSON.stringify(validate.metadata.errors),
  );
  assert.equal(
    validate.snapshot(sources.golden.snapshot),
    true,
    JSON.stringify(validate.snapshot.errors),
  );
  assert.deepEqual(sources.golden.snapshot.content, sources.golden.content);
  assert.equal(sources.golden.snapshot.contentHash, sources.golden.sha256Base64url);
  assert.equal(canonicalJson(sources.golden.content), sources.golden.canonicalContent);
  assert.equal(
    Buffer.byteLength(sources.golden.canonicalContent, "utf8"),
    sources.golden.canonicalContentUtf8Bytes,
  );
  assert.equal(
    createHash("sha256").update(sources.golden.canonicalContent, "utf8").digest("base64url"),
    sources.golden.sha256Base64url,
  );
});

test("invalid vectors cover every frozen failure boundary", () => {
  const { invalid } = loadSources();
  assert.deepEqual(invalid.errorCodes, [
    "invalid-json",
    "duplicate-key",
    "limit-exceeded",
    "invalid-content",
    "digest-mismatch",
  ]);
  const ids = new Set(invalid.cases.map(({ id }) => id));
  for (const id of [
    "invalid-utf8",
    "duplicate-json-key",
    "content-ingress-byte-limit",
    "metadata-ingress-byte-limit",
    "snapshot-ingress-byte-limit",
    "nesting-depth-limit",
    "aggregate-json-node-limit",
    "unknown-content-field",
    "unknown-nested-field",
    "formula-order",
    "formula-duplicate",
    "cask-order",
    "installed-order",
    "installed-duplicate",
    "c0-control",
    "c1-control",
    "unpaired-surrogate",
    "string-utf8-byte-limit",
    "package-record-limit",
    "installed-per-formula-limit",
    "installed-total-limit",
    "canonical-content-byte-limit",
    "linked-version-mismatch",
    "pinned-false-with-version",
    "pinned-true-without-version",
    "timestamp-grammar",
    "timestamp-calendar",
    "digest-grammar",
    "content-tampering",
  ]) {
    assert.equal(ids.has(id), true, `missing invalid vector ${id}`);
  }
});

test("the manifest itself contains only Unicode scalar text", () => {
  const sources = loadSources();
  const { invalid } = sources;
  assert.equal(containsUnpairedSurrogate(invalid), false);
  const surrogate = invalid.cases.find(({ id }) => id === "unpaired-surrogate");
  assert.equal(surrogate.source.kind, "raw-file");
  const raw = readFileSync(resolve(root, "vectors/invalid", surrogate.source.file), "utf8");
  const value = JSON.parse(raw);
  assert.equal(containsUnpairedSurrogate(value), true);
  assert.equal(validators(sources).content(value), false);
});

test("schema-invalid vectors are rejected while semantic vectors reach semantic validation", () => {
  const sources = loadSources();
  const validate = validators(sources);
  const schemaCases = sources.invalid.cases.filter(({ phase }) => phase === "schema");
  const semanticCases = sources.invalid.cases.filter(({ phase }) => phase === "semantic");
  assert.ok(schemaCases.length > 0);
  assert.ok(semanticCases.length > 0);
  for (const vector of schemaCases) {
    const value = vectorValue(sources.golden, vector.source);
    assert.equal(validate[vector.document](value), false, `${vector.id} unexpectedly validated`);
  }
  for (const vector of semanticCases) {
    const value = vectorValue(sources.golden, vector.source);
    assert.equal(
      validate[vector.document](value),
      true,
      `${vector.id} should reach semantic validation: ${JSON.stringify(validate[vector.document].errors)}`,
    );
  }
});

test("generated resource-limit vectors cross their declared bounds", () => {
  const sources = loadSources();
  const validate = validators(sources);
  const byId = new Map(sources.invalid.cases.map((vector) => [vector.id, vector]));

  const stringValue = generatedValue(sources.golden, byId.get("string-utf8-byte-limit").source);
  assert.equal(
    Buffer.byteLength(stringValue.casks[0].installedVersion),
    byId.get("string-utf8-byte-limit").source.encodedBytes,
  );
  assert.equal(validate.content(stringValue), true);

  const packages = generatedValue(sources.golden, byId.get("package-record-limit").source);
  assert.equal(packages.formulae.length + packages.casks.length, sources.limits.packageRecords + 1);

  const perFormula = generatedValue(sources.golden, byId.get("installed-per-formula-limit").source);
  assert.equal(
    perFormula.formulae[0].installed.length,
    sources.limits.installedVersionsPerFormula + 1,
  );
  assert.equal(validate.content(perFormula), false);

  const total = generatedValue(sources.golden, byId.get("installed-total-limit").source);
  assert.equal(
    total.formulae.reduce((count, formula) => count + formula.installed.length, 0),
    sources.limits.installedVersionRecords + 1,
  );
  assert.equal(validate.content(total), true);

  const canonical = generatedValue(sources.golden, byId.get("canonical-content-byte-limit").source);
  const canonicalBytes = Buffer.byteLength(canonicalJson(canonical));
  assert.ok(
    canonicalBytes >= byId.get("canonical-content-byte-limit").source.minimumCanonicalBytes,
  );
  assert.equal(validate.content(canonical), true);
});

test("raw and generated pre-decode vectors cross their named boundary exactly", () => {
  const sources = loadSources();
  const limits = sources.limits;
  const byId = new Map(sources.invalid.cases.map((vector) => [vector.id, vector]));
  const invalidUtf8 = byId.get("invalid-utf8");
  assert.equal(invalidUtf8.expectedError, "invalid-json");
  assert.throws(() =>
    new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(invalidUtf8.source.hex, "hex")),
  );
  const duplicate = byId.get("duplicate-json-key");
  const duplicatePath = resolve(root, "vectors/invalid", duplicate.source.file);
  assert.equal(existsSync(duplicatePath), true);
  const duplicateRaw = readFileSync(duplicatePath, "utf8");
  assert.match(duplicateRaw, /"hashRevision"\s*:\s*[^,]+,\s*"hashRevision"\s*:/);
  assert.doesNotThrow(() => JSON.parse(duplicateRaw));

  for (const [id, maximum] of [
    ["content-ingress-byte-limit", limits.ingressBytes.content],
    ["metadata-ingress-byte-limit", limits.ingressBytes.metadata],
    ["snapshot-ingress-byte-limit", limits.ingressBytes.snapshot],
  ]) {
    const raw = generatedText(byId.get(id).source, sources.golden);
    assert.equal(Buffer.byteLength(raw), maximum + 1, id);
    assert.doesNotThrow(() => JSON.parse(raw));
  }

  const depth = byId.get("nesting-depth-limit");
  assert.equal(depth.source.depth, limits.nestingDepth + 1);
  assert.doesNotThrow(() => JSON.parse(generatedText(depth.source, sources.golden)));

  const nodes = byId.get("aggregate-json-node-limit");
  assert.equal(nodes.source.scalarNodes + 1, limits.aggregateJsonNodes + 1);
  assert.doesNotThrow(() => JSON.parse(generatedText(nodes.source, sources.golden)));
});
