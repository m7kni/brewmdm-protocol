import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Go, Swift and TypeScript managed script bindings: every numeric bound comes only from managed-script-limits.v1.json;
// identifiers, closed vocabularies and text patterns come from the managed script, result,
// effective-policy v6 and custom attribute schemas.
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const read = (path) => readFileSync(resolve(root, path), "utf8");
const inputs = [
  "schema/managed-script-limits.v1.json",
  "schema/managed-script.v1.schema.json",
  "schema/managed-script.v2.schema.json",
  "schema/managed-script-result.v1.schema.json",
  "schema/effective-policy.v6.schema.json",
  "schema/custom-attributes.v1.schema.json",
];
const sources = inputs.map(read);
const [limits, script, scriptV2, result, policy, attributes] = sources.map(JSON.parse);
const defs = limits.$defs;
function bound(name, key) {
  const value = defs[name]?.[key];
  if (!Number.isSafeInteger(value)) throw new Error(`invalid managed-script-limits ${name}.${key}`);
  return value;
}
const unsigned = (name, key) => {
  const value = bound(name, key);
  if (value < 0) throw new Error(`negative managed-script-limits ${name}.${key}`);
  return value;
};
const purposes = ["admin", "attribute"];
const numeric = [
  ["AdminScriptsPerPolicy", unsigned("adminCount", "maxContains")],
  ["AttributeScriptsPerPolicy", unsigned("attributeCount", "maxContains")],
];
for (const purpose of purposes) {
  const name = purpose[0].toUpperCase() + purpose.slice(1);
  numeric.push(
    [`${name}BodyMinimumBytes`, unsigned(`${purpose}Body`, "minLength")],
    [`${name}BodyUTF8Bytes`, unsigned(`${purpose}Body`, "maxLength")],
    [`${name}TimeoutMillisecondsMinimum`, unsigned(`${purpose}TimeoutMilliseconds`, "minimum")],
    [`${name}TimeoutMillisecondsMaximum`, unsigned(`${purpose}TimeoutMilliseconds`, "maximum")],
    [`${name}OutputBytesPerStreamMinimum`, unsigned(`${purpose}OutputBytesPerStream`, "minimum")],
    [`${name}OutputBytesPerStreamMaximum`, unsigned(`${purpose}OutputBytesPerStream`, "maximum")],
    [`${name}OutputTextUTF8Bytes`, unsigned(`${purpose}OutputText`, "maxLength")],
    [`${name}IntervalSecondsMinimum`, unsigned(`${purpose}IntervalSeconds`, "minimum")],
    [`${name}IntervalSecondsMaximum`, unsigned(`${purpose}IntervalSeconds`, "maximum")],
    [`${name}ResultIngressBytes`, unsigned(`${purpose}ResultIngressBytes`, "maximum")],
  );
}
numeric.push(
  ["DurationMillisecondsMinimum", unsigned("durationMilliseconds", "minimum")],
  ["DurationMillisecondsMaximum", unsigned("durationMilliseconds", "maximum")],
  ["ExitCodeMinimum", unsigned("exitCode", "minimum")],
  ["ExitCodeMaximum", unsigned("exitCode", "maximum")],
  ["SignalMinimum", unsigned("signal", "minimum")],
  ["SignalMaximum", unsigned("signal", "maximum")],
  ["AttributeStringUTF8Bytes", unsigned("attributeString", "maxLength")],
);
const integerMinimum = bound("attributeInteger", "minimum");
const integerMaximum = bound("attributeInteger", "maximum");

const scheduleKinds = script.$defs.schedule.oneOf.map((branch) => branch.properties.kind.const);
const [once, recurring] = script.$defs.schedule.oneOf;
if (
  scheduleKinds.join() !== "once,recurring" ||
  once.properties.intervalSeconds !== undefined ||
  !recurring.required.includes("intervalSeconds")
)
  throw new Error("unexpected managed script schedule shape");
const outcomes = result.$defs.outcome.oneOf.flatMap(
  (branch) => branch.properties.kind.enum ?? [branch.properties.kind.const],
);
const refused = result.$defs.outcome.oneOf.find(
  (branch) => branch.properties.kind.const === "refused",
);
const [typedAttribute, unavailableAttribute] = result.$defs.attribute.oneOf;
const valuePattern = (valueType) =>
  typedAttribute.allOf.find((rule) => rule.if.properties.valueType.const === valueType).then
    .properties.value.pattern;
const vocabularies = {
  ManagedScriptV1Purpose: script.$defs.purpose.enum,
  ManagedScriptV1Interpreter: script.properties.interpreter.enum,
  ManagedScriptV1ExecutionContext: [script.properties.executionContext.const],
  ManagedScriptV2ExecutionContext: scriptV2.$defs.admin.properties.executionContext.enum,
  ManagedScriptV1Schedule: scheduleKinds,
  ManagedScriptV1AttributeValueType: attributes.$defs.valueType.enum,
  ManagedScriptResultV1Outcome: outcomes,
  ManagedScriptResultV1Refusal: refused.properties.reason.enum,
  ManagedScriptResultV1AttributeUnavailable: unavailableAttribute.properties.unavailableReason.enum,
};
if (vocabularies.ManagedScriptV1Purpose.join() !== purposes.join())
  throw new Error("unexpected managed script purposes");
for (const value of Object.values(vocabularies).flat())
  if (typeof value !== "string" || !/^[a-z0-9-]+$/u.test(value))
    throw new Error(`unexpected managed script identifier: ${value}`);
const identifiers = {
  ManagedScriptResultV1SchemaID: result.properties.schemaId.const,
  EffectivePolicyV6SchemaID: policy.properties.schemaId.const,
  EffectivePolicyV6PayloadSchemaRevision: policy.$defs.payload.properties.schemaRevision.const,
};
const policyVersion = policy.properties.protocolVersion.const;
if (!Number.isSafeInteger(policyVersion) || policyVersion < 1)
  throw new Error("invalid v6 version");

// JavaScript closes its newline-permissive $ with (?![\s\S]); Go's $ already means end of text.
function goPattern(source) {
  const closed = "$(?![\\s\\S])";
  if (!source.startsWith("^") || !source.endsWith(closed))
    throw new Error(`unexpected pattern ${source}`);
  return source.slice(0, -closed.length + 1).replace(/\\u([0-9A-Fa-f]{4})/gu, "\\x{$1}");
}
const patterns = {
  managedScriptV1BodyPatternSource: goPattern(script.properties.body.pattern),
  managedScriptResultV1StringValuePatternSource: goPattern(valuePattern("string")),
  managedScriptResultV1DateTimeValuePatternSource: goPattern(valuePattern("date-time")),
};

const pascal = (value) =>
  value
    .split("-")
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join("");
const camel = (value) => value[0].toLowerCase() + value.slice(1);
const q = JSON.stringify;
const fingerprint = createHash("sha256").update(sources.join("\0")).digest("hex");
const go = execFileSync("gofmt", [], {
  input: `// Generated by typescript/scripts/generate-managed-script.mjs. DO NOT EDIT.
// source-fingerprint: ${fingerprint}

package protocol

const (
${numeric.map(([name, value]) => `\tManagedScriptV1${name} uint64 = ${value}`).join("\n")}
\tManagedScriptV1AttributeIntegerMinimum int64 = ${integerMinimum}
\tManagedScriptV1AttributeIntegerMaximum int64 = ${integerMaximum}
${Object.entries(identifiers)
  .map(([name, value]) => `\t${name} = ${q(value)}`)
  .join("\n")}
\tEffectivePolicyV6ProtocolVersion uint64 = ${policyVersion}
${Object.entries(vocabularies)
  .flatMap(([prefix, values]) => values.map((value) => `\t${prefix}${pascal(value)} = ${q(value)}`))
  .join("\n")}
)

${Object.entries(patterns)
  .map(([name, value]) => `const ${name} = ${q(value)}`)
  .join("\n")}

// The closed vocabularies, in schema order.
var (
${Object.entries(vocabularies)
  .map(([prefix, values]) => `\t${camel(prefix)}Values = []string{${values.map(q).join(", ")}}`)
  .join("\n")}
)
`,
}).toString();
// Swift and TypeScript constants: the same bounds, identifiers and vocabularies, never a second source.
const lower = (value) => value[0].toLowerCase() + value.slice(1);
const vocabularyNames = {
  ManagedScriptV1Purpose: ["Purpose", "V1"],
  ManagedScriptV1Interpreter: ["Interpreter", "V1"],
  ManagedScriptV1ExecutionContext: ["ExecutionContext", "V1"],
  ManagedScriptV2ExecutionContext: ["ExecutionContext", "V2"],
  ManagedScriptV1Schedule: ["Schedule", "V1"],
  ManagedScriptV1AttributeValueType: ["AttributeValueType", "V1"],
  ManagedScriptResultV1Outcome: ["ResultOutcome", "V1"],
  ManagedScriptResultV1Refusal: ["ResultRefusal", "V1"],
  ManagedScriptResultV1AttributeUnavailable: ["ResultAttributeUnavailable", "V1"],
};
if (Object.keys(vocabularyNames).join() !== Object.keys(vocabularies).join())
  throw new Error("managed script vocabulary names drifted");
const unionOf = (values) => values.map(q).join(" | ");
const scriptHeader = `// Generated by typescript/scripts/generate-managed-script.mjs. Do not edit.\n// source-fingerprint: ${fingerprint}\n`;
const typescript = `// biome-ignore-all format: generated source
${scriptHeader}
export const managedScriptLimitsV1 = Object.freeze({
${numeric.map(([name, value]) => `  ${lower(name)}: ${value},`).join("\n")}
  attributeIntegerMinimum: ${integerMinimum},
  attributeIntegerMaximum: ${integerMaximum},
} as const);
export const managedScriptResultSchemaIdV1 = ${q(identifiers.ManagedScriptResultV1SchemaID)} as const;
export const effectivePolicySchemaIdV6 = ${q(identifiers.EffectivePolicyV6SchemaID)} as const;
export const effectivePolicyPayloadSchemaRevisionV6 = ${q(identifiers.EffectivePolicyV6PayloadSchemaRevision)} as const;
export const effectivePolicyProtocolVersionV6 = ${policyVersion} as const;
${Object.entries(vocabularies)
  .map(([prefix, values]) => {
    const [stem, version] = vocabularyNames[prefix];
    const name = `managedScript${stem}`;
    return [
      ...values.map(
        (value) => `export const ${name}${pascal(value)}${version} = ${q(value)} as const;`,
      ),
      `export const ${name}ValuesV${version.slice(1)} = Object.freeze([${values.map(q).join(", ")}] as const);`,
      `export type ${name.replace("managedScript", "ManagedScript")}${version} = ${unionOf(values)};`,
    ].join("\n");
  })
  .join("\n")}
export const managedScriptBodyPatternSourceV1 = ${q(script.properties.body.pattern)};
export const managedScriptResultStringValuePatternSourceV1 = ${q(valuePattern("string"))};
export const managedScriptResultDateTimeValuePatternSourceV1 = ${q(valuePattern("date-time"))};
`;
const swift = `${scriptHeader}
import Foundation

public enum ManagedScriptLimitsV1 {
${numeric.map(([name, value]) => `  public static let ${lower(name)}: UInt64 = ${value}`).join("\n")}
  public static let attributeIntegerMinimum: Int64 = ${integerMinimum}
  public static let attributeIntegerMaximum: Int64 = ${integerMaximum}
}
public enum ManagedScriptV1Constants {
  public static let resultSchemaId = ${q(identifiers.ManagedScriptResultV1SchemaID)}
  public static let effectivePolicySchemaIdV6 = ${q(identifiers.EffectivePolicyV6SchemaID)}
  public static let effectivePolicyPayloadSchemaRevisionV6 = ${q(identifiers.EffectivePolicyV6PayloadSchemaRevision)}
  public static let effectivePolicyProtocolVersionV6: UInt64 = ${policyVersion}
${Object.entries(vocabularies)
  .flatMap(([prefix, values]) => {
    const [stem, version] = vocabularyNames[prefix];
    const name = lower(stem) + (stem === "ExecutionContext" ? version : "");
    return [
      ...values.map((value) => `  public static let ${name}${pascal(value)} = ${q(value)}`),
      `  public static let ${name}Values: [String] = [${values.map(q).join(", ")}]`,
    ];
  })
  .join("\n")}
  public static let bodyPattern = ${q(patterns.managedScriptV1BodyPatternSource)}
  public static let resultStringValuePattern = ${q(patterns.managedScriptResultV1StringValuePatternSource)}
  public static let resultDateTimeValuePattern = ${q(patterns.managedScriptResultV1DateTimeValuePatternSource)}
}
`;
const outputs = {
  "go/protocol/managed_script_generated.go": go,
  "swift/Sources/BrewMDMProtocol/Generated/ManagedScriptV1.swift": swift,
  "typescript/src/managed-script-generated.ts": typescript,
};
const check = process.argv.includes("--check");
for (const [path, content] of Object.entries(outputs)) {
  const target = resolve(root, path);
  if (check) {
    if (readFileSync(target, "utf8") !== content)
      throw new Error(`generated managed script output is stale: ${path}`);
  } else {
    writeFileSync(target, content);
  }
}
