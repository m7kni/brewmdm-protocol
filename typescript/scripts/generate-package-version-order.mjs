import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { adminScriptContract } from "./admin-script-contract.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const read = (path) => readFileSync(resolve(root, path), "utf8");
const inputs = [
  "schema/package-version-order-limits.v1.json",
  "schema/effective-policy.v3.schema.json",
  "schema/effective-policy-limits.v1.json",
  "schema/device-authentication.v2.schema.json",
  "schema/device-authentication-limits.v2.json",
  "schema/admin-script-limits.v1.json",
];
const sources = inputs.map(read);
const [limits, v3, policyLimits, auth, authLimits, scriptLimits] = sources.map(JSON.parse);
for (const [key, value] of Object.entries(scriptLimits)) {
  if (!Number.isSafeInteger(value) || value < 1)
    throw new Error(`invalid admin-script limit: ${key}`);
}
for (const key of [
  "formatVersion",
  "comparisonTextUtf8Bytes",
  "maximumFormulaRevision",
  "versionCeilingsEntries",
]) {
  if (!Number.isSafeInteger(limits[key]) || limits[key] < 1)
    throw new Error(`invalid package-version-order limit: ${key}`);
}
// Generate a decimal range, not a numeric parser or a handwritten revision literal.
// Leading zeroes are insignificant and are consumed separately by the caller pattern.
function decimalRange(maximum) {
  const text = String(maximum);
  const alternatives = ["0"];
  for (let length = 1; length < text.length; length++)
    alternatives.push(`[1-9][0-9]{${length - 1}}`);
  for (let i = 0; i < text.length; i++) {
    const digit = Number(text[i]);
    const minimum = i === 0 ? 1 : 0;
    if (digit > minimum)
      alternatives.push(
        `${text.slice(0, i)}[${minimum}-${digit - 1}][0-9]{${text.length - i - 1}}`,
      );
  }
  alternatives.push(text);
  return `(?:${alternatives.join("|")})`;
}
const core = "[0-9]+(?:\\.[0-9]+)*";
// The negative lookahead closes JS's otherwise newline-permissive $ anchor.
const caskPattern = `^${core}$(?![\\s\\S])`;
const formulaPattern = `^${core}(?:_0*${decimalRange(limits.maximumFormulaRevision)})?$(?![\\s\\S])`;
const policyID = "urn:brewmdm:protocol:effective-policy:v4";
const candidateID = "urn:brewmdm:protocol:reader-capability-candidate:v2";
const capability = "version-ceilings-enforcement/v1";
const relations = ["less", "equal", "greater", "incomparable"];
const reasons = [
  "",
  "unknown-kind",
  "invalid-text",
  "version-too-long",
  "floating-version",
  "unsupported-syntax",
  "revision-out-of-range",
];
const v4 = structuredClone(v3);
v4.$id = policyID;
v4.title = "BrewMDM immutable effective policy v4";
v4.properties.schemaId.const = policyID;
v4.properties.protocolVersion.const = 4;
v4.$defs.payload.properties.schemaRevision.const = "brewmdm.effective-policy/v4";
v4.$defs.payload.properties.versionCeilings = {
  type: "array",
  minItems: 1,
  maxItems: limits.versionCeilingsEntries,
  items: { $ref: "#/$defs/versionCeiling" },
  $comment:
    "Strict codecs additionally enforce tuple UTF-8 ordering and uniqueness by package kind/identity, complete original-envelope budgets, and capability admission. Schema validation alone is not activation/signature proof.",
};
v4.$defs.versionCeiling = {
  type: "object",
  additionalProperties: false,
  required: ["package", "maximumVersion"],
  properties: {
    package: { $ref: "#/$defs/packageReference" },
    maximumVersion: {
      type: "string",
      minLength: 1,
      maxLength: limits.comparisonTextUtf8Bytes,
      pattern: formulaPattern,
    },
  },
  allOf: [
    {
      if: {
        properties: {
          package: { type: "object", properties: { kind: { const: "cask" } }, required: ["kind"] },
        },
        required: ["package"],
      },
      // biome-ignore lint/suspicious/noThenProperty: JSON Schema conditional keyword, not a thenable.
      then: { properties: { maximumVersion: { type: "string", pattern: caskPattern } } },
    },
  ],
};
// Inherited authorities remain the existing registries, never a new aggregate budget.
if (v4.properties.canonicalPayloadLength.maximum !== policyLimits.canonicalPayloadBytes)
  throw new Error("inherited payload byte authority drift");
const scripts = adminScriptContract(scriptLimits, v4);
const capabilities = [auth.$defs.readerCapability.const, capability, scripts.capability].sort();
const candidate = {
  $schema: auth.$schema,
  $id: candidateID,
  title: "BrewMDM tagged reader capability candidate v2",
  type: "object",
  additionalProperties: false,
  required: ["schemaId", "deviceId", "keyId"],
  properties: {
    schemaId: { const: candidateID },
    deviceId: { $ref: `${auth.$id}#/$defs/uuid` },
    keyId: { $ref: `${auth.$id}#/$defs/uuid` },
    readerCapabilities: {
      type: "array",
      minItems: 1,
      maxItems: authLimits.maximumReaderCapabilities,
      uniqueItems: true,
      items: { enum: capabilities },
    },
  },
  $comment:
    "Separate identity: legacy candidate-v1 accepted sets and APIs are unchanged. Strict codecs enforce UTF-8 byte ordering and device-authentication-limits.v2.json original-byte ingress/nesting/node bounds. This candidate does not change authentication proof v2.",
};
const json = (value) =>
  execFileSync(
    resolve(root, "node_modules/.bin/biome"),
    ["format", "--stdin-file-path=generated.json"],
    {
      cwd: root,
      input: `${JSON.stringify(value, null, 2)}\n`,
    },
  ).toString();
const schemas = {
  "schema/effective-policy.v4.schema.json": json(v4),
  "schema/reader-capability-candidate.v2.schema.json": json(candidate),
  "schema/admin-script-result.v1.schema.json": json(scripts.result),
};
const fingerprint = createHash("sha256")
  .update([...sources, ...Object.values(schemas)].join("\0"))
  .digest("hex");
const header = `// Generated by typescript/scripts/generate-package-version-order.mjs. Do not edit.\n// source-fingerprint: ${fingerprint}\n`;
const union = (values) => values.map(JSON.stringify).join(" | ");
const pascal = (value) =>
  value
    .split("-")
    .map((s) => s[0].toUpperCase() + s.slice(1))
    .join("");
const goSource = (pkg, text) =>
  execFileSync("gofmt", [], {
    input: `${header.replace("Do not edit.", "DO NOT EDIT.")}\npackage ${pkg}\n${text}`,
  }).toString();
const modelFields = (fields, types) =>
  Object.entries(fields).map(([name, type]) => {
    const optional = type.endsWith("?");
    const base = optional ? type.slice(0, -1) : type;
    return [name, types[base] ?? base, optional];
  });
const scriptModels = Object.entries(scripts.models);
const goFields = (fields) =>
  modelFields(fields, { text: "string", integer: "uint64", texts: "[]string" })
    .map(([name, type, optional]) => {
      const field = (name[0].toUpperCase() + name.slice(1)).replace(/Id$/, "ID");
      return `${field} ${optional ? "*" : ""}${type} \x60json:"${name}${optional ? ",omitempty" : ""}"\x60`;
    })
    .join("\n");
const outputs = {
  ...schemas,
  "typescript/src/package-version-order-generated.ts": `// biome-ignore-all format: generated source\n${header}
export const packageVersionOrderLimitsV1 = Object.freeze(${JSON.stringify(limits, null, 2)} as const);
export type PackageVersionRelationV1 = ${union(relations)};
export type PackageVersionReasonV1 = ${union(reasons)};
export interface PackageVersionComparisonV1 { readonly relation: PackageVersionRelationV1; readonly reason: PackageVersionReasonV1; }
export const effectivePolicySchemaIdV4 = ${JSON.stringify(policyID)} as const;
export const versionCeilingsEnforcementCapabilityV1 = ${JSON.stringify(capability)} as const;
export const readerCapabilityCandidateSchemaIdV2 = ${JSON.stringify(candidateID)} as const;
export type ReaderCapabilityV2 = ${union(capabilities)};
export interface ReaderCapabilityCandidateV2 { readonly schemaId: typeof readerCapabilityCandidateSchemaIdV2; readonly deviceId: string; readonly keyId: string; readonly readerCapabilities?: readonly ReaderCapabilityV2[]; }
export interface VersionCeilingV1 { readonly package: { readonly kind: "formula" | "cask"; readonly identity: string }; readonly maximumVersion: string; }
export const adminScriptPolicyCapabilityV1 = ${JSON.stringify(scripts.capability)} as const;
export const adminScriptResultSchemaIdV1 = ${JSON.stringify(scripts.resultId)} as const;
export const adminScriptRunAsV1 = ${JSON.stringify(scripts.runAs)} as const;
export const adminScriptKeyPatternV1 = ${JSON.stringify(scripts.keyPattern)} as const;
export const adminScriptLimitsV1 = Object.freeze(${JSON.stringify(scriptLimits, null, 2)} as const);
${scriptModels
  .map(
    ([name, fields]) =>
      `export interface ${name} { ${modelFields(fields, {
        text: "string",
        integer: "number",
        texts: "readonly string[]",
      })
        .map(([field, type, optional]) => `readonly ${field}${optional ? "?" : ""}: ${type};`)
        .join(" ")} }`,
  )
  .join("\n")}
export type EffectivePolicyPayloadV4 = Omit<import("./version-lock.js").EffectivePolicyPayloadV3, "schemaRevision"> & { readonly schemaRevision: "brewmdm.effective-policy/v4"; readonly versionCeilings?: readonly VersionCeilingV1[]; readonly adminScripts?: readonly AdminScriptV1[]; };
export type EffectivePolicyBundleV4 = Omit<import("./version-lock.js").EffectivePolicyBundleV3, "schemaId" | "protocolVersion" | "payload"> & { readonly schemaId: typeof effectivePolicySchemaIdV4; readonly protocolVersion: 4; readonly payload: EffectivePolicyPayloadV4; };
`,
  "go/packageversion/generated.go": goSource(
    "packageversion",
    `const (\n${Object.entries(limits)
      .map(([k, v]) => `${pascal(k)}V1 uint64 = ${v}`)
      .join(
        "\n",
      )}\n)\ntype RelationV1 string\ntype ReasonV1 string\nconst (\n${relations.map((v) => `Relation${pascal(v)}V1 RelationV1 = ${JSON.stringify(v)}`).join("\n")}\n${reasons.map((v) => `Reason${v ? pascal(v) : "None"}V1 ReasonV1 = ${JSON.stringify(v)}`).join("\n")}\n)\ntype ComparisonV1 struct { Relation RelationV1 \x60json:"relation"\x60; Reason ReasonV1 \x60json:"reason"\x60 }\n`,
  ),
  "go/deviceauthv2/reader_candidate_v2_generated.go": goSource(
    "deviceauthv2",
    `const ReaderCapabilityCandidateSchemaIDV2 = ${JSON.stringify(candidateID)}\nconst VersionCeilingsEnforcementCapabilityV1 = ${JSON.stringify(capability)}\nconst AdminScriptPolicyCapabilityV1 = ${JSON.stringify(scripts.capability)}\ntype ReaderCapabilityCandidateV2 struct { SchemaID string \x60json:"schemaId"\x60; DeviceID string \x60json:"deviceId"\x60; KeyID string \x60json:"keyId"\x60; ReaderCapabilities []string \x60json:"readerCapabilities,omitempty"\x60 }\n`,
  ),
  "go/protocol/admin_script_v1_generated.go": goSource(
    "protocol",
    `const AdminScriptResultSchemaIDV1 = ${JSON.stringify(scripts.resultId)}\nconst adminScriptRunAsV1 = ${JSON.stringify(scripts.runAs)}\nconst (\n${Object.entries(
      scriptLimits,
    )
      .map(([key, value]) => `AdminScript${pascal(key)}V1 = ${value}`)
      .join(
        "\n",
      )}\n)\n${scriptModels.map(([name, fields]) => `type ${name} struct {\n${goFields(fields)}\n}`).join("\n")}\n`,
  ),
  "go/protocol/effective_policy_v4_generated.go": goSource(
    "protocol",
    `const EffectivePolicySchemaIDV4 = ${JSON.stringify(policyID)}\ntype VersionCeilingV1 struct { Package EffectivePolicyBundleV2PackageReference \x60json:"package"\x60; MaximumVersion string \x60json:"maximumVersion"\x60 }\ntype EffectivePolicyPayloadV4 struct { SchemaRevision string \x60json:"schemaRevision"\x60; Formulae EffectivePolicySectionV2 \x60json:"formulae"\x60; Casks EffectivePolicySectionV2 \x60json:"casks"\x60; ForbiddenLicences []string \x60json:"forbiddenLicences,omitempty"\x60; ForbiddenPackages []EffectivePolicyBundleV2PackageReference \x60json:"forbiddenPackages,omitempty"\x60; AllowedTaps []string \x60json:"allowedTaps,omitempty"\x60; AdministratorContact *EffectivePolicyBundleV2AdministratorContact \x60json:"administratorContact,omitempty"\x60; UpgradeSafety *EffectivePolicyBundleV2UpgradeSafety \x60json:"upgradeSafety,omitempty"\x60; VersionLockAssignment *VersionLockAssignmentV1 \x60json:"versionLockAssignment,omitempty"\x60; VersionCeilings []VersionCeilingV1 \x60json:"versionCeilings,omitempty"\x60; AdminScripts []AdminScriptV1 \x60json:"adminScripts,omitempty"\x60 }\ntype EffectivePolicyBundleV4 struct { SchemaID string \x60json:"schemaId"\x60; ProtocolVersion uint64 \x60json:"protocolVersion"\x60; InstanceID string \x60json:"instanceId"\x60; DeviceID string \x60json:"deviceId"\x60; BaselineRevision uint64 \x60json:"baselineRevision"\x60; EffectiveRevision uint64 \x60json:"effectiveRevision"\x60; SigningKeyEpoch uint64 \x60json:"signingKeyEpoch"\x60; IssuedAt uint64 \x60json:"issuedAt"\x60; Payload EffectivePolicyPayloadV4 \x60json:"payload"\x60; CanonicalPayloadSHA256 string \x60json:"canonicalPayloadSha256"\x60; CanonicalPayloadLength uint64 \x60json:"canonicalPayloadLength"\x60; Signatures []EffectivePolicySignatureV2 \x60json:"signatures"\x60 }\n`,
  ),
};
// Swift value models are not strict wire decoders. Public construction remains available to codec owners.
function swiftStruct(name, fields) {
  return `public struct ${name}: Codable, Equatable, Sendable {\n${fields.map(([n, t]) => `  public var ${n}: ${t}`).join("\n")}\n  public init(${fields.map(([n, t]) => `${n}: ${t}${t.endsWith("?") ? " = nil" : ""}`).join(", ")}) {\n${fields.map(([n]) => `    self.${n} = ${n}`).join("\n")}\n  }\n}\n`;
}
outputs["swift/Sources/BrewMDMProtocol/Generated/PackageVersionOrderV1.swift"] =
  header +
  `
public enum PackageVersionOrderLimitsV1 {\n${Object.entries(limits)
    .map(([k, v]) => `  public static let ${k}: UInt64 = ${v}`)
    .join("\n")}\n}
public enum PackageVersionRelationV1: String, Codable, Sendable { case ${relations.join(", ")} }
public enum PackageVersionReasonV1: String, Codable, Sendable {\n${reasons.map((v) => `  case ${v ? v.replace(/-([a-z])/g, (_, c) => c.toUpperCase()) : "none"} = ${JSON.stringify(v)}`).join("\n")}\n}
` +
  swiftStruct("PackageVersionComparisonV1", [
    ["relation", "PackageVersionRelationV1"],
    ["reason", "PackageVersionReasonV1"],
  ]) +
  `
public let effectivePolicySchemaIdV4 = ${JSON.stringify(policyID)}
public let readerCapabilityCandidateSchemaIdV2 = ${JSON.stringify(candidateID)}
public let versionCeilingsEnforcementCapabilityV1 = ${JSON.stringify(capability)}
public let adminScriptPolicyCapabilityV1 = ${JSON.stringify(scripts.capability)}
public let adminScriptResultSchemaIdV1 = ${JSON.stringify(scripts.resultId)}
public let adminScriptRunAsV1 = ${JSON.stringify(scripts.runAs)}
public enum AdminScriptLimitsV1 {
${Object.entries(scriptLimits)
  .map(([key, value]) => `  public static let ${key} = ${value}`)
  .join("\n")}
}
` +
  scriptModels
    .map(([name, fields]) =>
      swiftStruct(
        name,
        modelFields(fields, { text: "String", integer: "UInt64", texts: "[String]" }).map(
          ([field, type, optional]) => [field, `${type}${optional ? "?" : ""}`],
        ),
      ),
    )
    .join("") +
  swiftStruct("ReaderCapabilityCandidateV2", [
    ["schemaId", "String"],
    ["deviceId", "String"],
    ["keyId", "String"],
    ["readerCapabilities", "[String]?"],
  ]) +
  swiftStruct("VersionCeilingV1", [
    ["package", "EffectivePolicyEnvelopeV2PackageReference"],
    ["maximumVersion", "String"],
  ]) +
  swiftStruct("EffectivePolicyPayloadV4", [
    ["schemaRevision", "String"],
    ["formulae", "EffectivePolicyRulesV2"],
    ["casks", "EffectivePolicyRulesV2"],
    ["forbiddenLicences", "[String]?"],
    ["forbiddenPackages", "[EffectivePolicyEnvelopeV2PackageReference]?"],
    ["allowedTaps", "[String]?"],
    ["administratorContact", "EffectivePolicyEnvelopeV2AdministratorContact?"],
    ["upgradeSafety", "EffectivePolicyEnvelopeV2UpgradeSafety?"],
    ["versionLockAssignment", "VersionLockAssignmentV1?"],
    ["versionCeilings", "[VersionCeilingV1]?"],
    ["adminScripts", "[AdminScriptV1]?"],
  ]) +
  swiftStruct("EffectivePolicyEnvelopeV4", [
    ["schemaId", "String"],
    ["protocolVersion", "UInt64"],
    ["instanceId", "String"],
    ["deviceId", "String"],
    ["baselineRevision", "UInt64"],
    ["effectiveRevision", "UInt64"],
    ["signingKeyEpoch", "UInt64"],
    ["issuedAt", "UInt64"],
    ["payload", "EffectivePolicyPayloadV4"],
    ["canonicalPayloadSha256", "String"],
    ["canonicalPayloadLength", "UInt64"],
    ["signatures", "[EffectivePolicySignatureV2]"],
  ]);
for (const name of [
  "package-version-order-v1",
  "package-version-order-bytes-v1",
  "package-version-order-utf16-v1",
])
  outputs[`typescript/vectors/${name}.json`] = read(`vectors/comparison/${name}.json`);
for (const [packaged, source] of Object.entries({
  "admin-script-v1": "valid/admin-script-v1",
  "admin-script-invalid-v1": "invalid/admin-script-v1",
  "effective-policy-v4": "valid/effective-policy-v4",
  "effective-policy-invalid-v4": "invalid/effective-policy-v4",
  "reader-capability-candidate-v2": "valid/reader-capability-candidate-v2",
  "reader-capability-candidate-invalid-v2": "invalid/reader-capability-candidate-v2",
}))
  outputs[`typescript/vectors/${packaged}.json`] = read(`vectors/${source}.json`);
const check = process.argv.includes("--check");
for (const [path, content] of Object.entries(outputs)) {
  const target = resolve(root, path);
  if (check) {
    if (readFileSync(target, "utf8") !== content)
      throw new Error(`generated package-version-order output is stale: ${path}`);
  } else {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
  }
}
