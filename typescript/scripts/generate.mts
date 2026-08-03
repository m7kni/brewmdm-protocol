import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

type JsonObject = Record<string, unknown>;

const typescriptRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryRoot = resolve(typescriptRoot, "..");
const sourcePaths = {
  content: resolve(repositoryRoot, "schema/homebrew-inventory-content.v1.schema.json"),
  metadata: resolve(repositoryRoot, "schema/homebrew-inventory-metadata.v1.schema.json"),
  snapshot: resolve(repositoryRoot, "schema/homebrew-inventory-snapshot.v1.schema.json"),
  limits: resolve(repositoryRoot, "schema/protocol-limits.v1.json"),
  golden: resolve(repositoryRoot, "vectors/valid/homebrew-inventory-v1.json"),
  deviceAuthentication: resolve(repositoryRoot, "vectors/valid/device-authentication-v1.json"),
  invalid: resolve(repositoryRoot, "vectors/invalid/manifest.json"),
  deviceAuthenticationInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/device-authentication-v1.json",
  ),
  deviceAuthenticationDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/device-auth-duplicate-key.raw",
  ),
  deviceEnrollmentSurrogate: resolve(
    repositoryRoot,
    "vectors/invalid/device-enrollment-unpaired-surrogate.raw",
  ),
  deviceLifecycle: resolve(repositoryRoot, "vectors/valid/device-lifecycle-v1.json"),
  deviceLifecycleInvalid: resolve(repositoryRoot, "vectors/invalid/device-lifecycle-v1.json"),
  deviceLifecycleDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/device-lifecycle-duplicate-key.raw",
  ),
  deviceLifecycleSurrogate: resolve(
    repositoryRoot,
    "vectors/invalid/device-lifecycle-unpaired-surrogate.raw",
  ),
  effectivePolicy: resolve(repositoryRoot, "vectors/valid/effective-policy-v1.json"),
  effectivePolicyInvalid: resolve(repositoryRoot, "vectors/invalid/effective-policy-v1.json"),
  duplicate: resolve(repositoryRoot, "vectors/invalid/duplicate-content-key.raw"),
  surrogate: resolve(repositoryRoot, "vectors/invalid/unpaired-surrogate.raw"),
} as const;
const outputPath = resolve(typescriptRoot, "src/generated.ts");
const vectorOutputs = {
  golden: resolve(typescriptRoot, "vectors/homebrew-inventory-v1.json"),
  deviceAuthentication: resolve(typescriptRoot, "vectors/device-authentication-v1.json"),
  invalid: resolve(typescriptRoot, "vectors/invalid-manifest.json"),
  deviceAuthenticationInvalid: resolve(
    typescriptRoot,
    "vectors/device-authentication-invalid-v1.json",
  ),
  deviceAuthenticationDuplicate: resolve(typescriptRoot, "vectors/device-auth-duplicate-key.raw"),
  deviceEnrollmentSurrogate: resolve(
    typescriptRoot,
    "vectors/device-enrollment-unpaired-surrogate.raw",
  ),
  deviceLifecycle: resolve(typescriptRoot, "vectors/device-lifecycle-v1.json"),
  deviceLifecycleInvalid: resolve(typescriptRoot, "vectors/device-lifecycle-invalid-v1.json"),
  deviceLifecycleDuplicate: resolve(typescriptRoot, "vectors/device-lifecycle-duplicate-key.raw"),
  deviceLifecycleSurrogate: resolve(
    typescriptRoot,
    "vectors/device-lifecycle-unpaired-surrogate.raw",
  ),
  effectivePolicy: resolve(typescriptRoot, "vectors/effective-policy-v1.json"),
  effectivePolicyInvalid: resolve(typescriptRoot, "vectors/effective-policy-invalid-v1.json"),
  duplicate: resolve(typescriptRoot, "vectors/duplicate-content-key.raw"),
  surrogate: resolve(typescriptRoot, "vectors/unpaired-surrogate.raw"),
} as const;

function object(value: unknown, label: string): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`Unsupported protocol source at ${label}`);
  }
  return value as JsonObject;
}

function strings(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new Error(`Unsupported protocol source at ${label}`);
  }
  return value;
}

function propertyName(value: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(value) ? value : JSON.stringify(value);
}

function typescriptValue(value: unknown, indent = ""): string {
  if (typeof value !== "object" || value === null) return JSON.stringify(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    const arrayIndent = indent === "" ? "  " : indent;
    return `${arrayIndent}[\n${value
      .map((item) => `${arrayIndent}  ${typescriptValue(item, `${arrayIndent}  `)},`)
      .join("\n")}\n${arrayIndent}]`;
  }
  return `{\n${Object.entries(value)
    .map(
      ([key, child]) =>
        `${indent}  ${propertyName(key)}: ${typescriptValue(child, `${indent}  `)},`,
    )
    .join("\n")}\n${indent}}`;
}

function schemaType(
  schemaInput: unknown,
  definitions: JsonObject,
  referenceNames: Readonly<Record<string, string>>,
  indent = "",
): string {
  const schema = object(schemaInput, "schema node");
  if (typeof schema.$ref === "string") {
    if (schema.$ref.startsWith("#/$defs/")) {
      const name = schema.$ref.slice("#/$defs/".length);
      const generatedName = referenceNames[name];
      if (generatedName !== undefined) return generatedName;
      const referenced = definitions[name];
      if (referenced === undefined)
        throw new Error(`Unknown local schema reference ${schema.$ref}`);
      return schemaType(referenced, definitions, referenceNames, indent);
    }
    if (schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-content:v1") {
      return "HomebrewInventoryContentV1";
    }
    throw new Error(`Unsupported external schema reference ${schema.$ref}`);
  }
  if (Object.hasOwn(schema, "const")) return JSON.stringify(schema.const);
  if (Array.isArray(schema.allOf)) {
    return [
      ...new Set(schema.allOf.map((part) => schemaType(part, definitions, referenceNames, indent))),
    ].join(" & ");
  }
  if (schema.type === "object") {
    const properties = object(schema.properties, "object properties");
    const required = new Set(strings(schema.required, "object required"));
    const lines = Object.entries(properties).map(([name, property]) => {
      const optional = required.has(name) ? "" : "?";
      return `${indent}  readonly ${propertyName(name)}${optional}: ${schemaType(
        property,
        definitions,
        referenceNames,
        `${indent}  `,
      )};`;
    });
    return `{\n${lines.join("\n")}\n${indent}}`;
  }
  if (schema.type === "array") {
    const itemType = schemaType(schema.items, definitions, referenceNames, indent);
    return `readonly ${itemType.includes(" | ") ? `(${itemType})` : itemType}[]`;
  }
  if (Array.isArray(schema.type)) {
    return schema.type
      .map((type) => schemaType({ type }, definitions, referenceNames, indent))
      .join(" | ");
  }
  if (Array.isArray(schema.oneOf)) {
    return [
      ...new Set(schema.oneOf.map((part) => schemaType(part, definitions, referenceNames, indent))),
    ].join(" | ");
  }
  if (schema.type === "string") return "string";
  if (schema.type === "boolean") return "boolean";
  if (schema.type === "null") return "null";
  throw new Error(`Unsupported protocol schema construct: ${JSON.stringify(schema)}`);
}

function readSource(path: string): { readonly text: string; readonly json: JsonObject } {
  const text = readFileSync(path, "utf8");
  return { text, json: object(JSON.parse(text), path) };
}

export function renderGeneratedSource(): string {
  const content = readSource(sourcePaths.content);
  const metadata = readSource(sourcePaths.metadata);
  const snapshot = readSource(sourcePaths.snapshot);
  const limits = readSource(sourcePaths.limits);
  const golden = readSource(sourcePaths.golden);
  const invalid = readSource(sourcePaths.invalid);
  const duplicateText = readFileSync(sourcePaths.duplicate, "utf8");
  const surrogateBytes = readFileSync(sourcePaths.surrogate);
  const sourceDigest = createHash("sha256")
    .update(content.text)
    .update(metadata.text)
    .update(snapshot.text)
    .update(limits.text)
    .update(golden.text)
    .update(invalid.text)
    .update(duplicateText)
    .update(surrogateBytes)
    .digest("hex");

  const contentDefinitions = object(content.json.$defs, "content $defs");
  const metadataDefinitions = object(metadata.json.$defs, "metadata $defs");
  const snapshotDefinitions = object(snapshot.json.$defs, "snapshot $defs");
  const contentReferences = {
    formulaIdentity: "HomebrewInventoryFormulaIdentityV1",
    caskIdentity: "HomebrewInventoryCaskIdentityV1",
    installedVersion: "HomebrewInventoryInstalledVersionV1",
    formula: "HomebrewInventoryFormulaV1",
    cask: "HomebrewInventoryCaskV1",
  };
  const sourceVersionReference = { sourceVersions: "HomebrewInventorySourceVersionsV1" };

  const declarations = [
    ["HomebrewInventoryFormulaIdentityV1", contentDefinitions.formulaIdentity],
    ["HomebrewInventoryCaskIdentityV1", contentDefinitions.caskIdentity],
    ["HomebrewInventoryInstalledVersionV1", contentDefinitions.installedVersion],
    ["HomebrewInventoryFormulaV1", contentDefinitions.formula],
    ["HomebrewInventoryCaskV1", contentDefinitions.cask],
    ["HomebrewInventoryContentV1", content.json],
  ] as const;
  const renderedContent = declarations
    .map(
      ([name, schema]) =>
        `export type ${name} = ${schemaType(schema, contentDefinitions, contentReferences)};`,
    )
    .join("\n\n");
  const renderedSourceVersions = `export type HomebrewInventorySourceVersionsV1 = ${schemaType(
    metadataDefinitions.sourceVersions,
    metadataDefinitions,
    sourceVersionReference,
  )};`;
  const renderedMetadata = `export type HomebrewInventoryMetadataV1 = ${schemaType(
    metadata.json,
    metadataDefinitions,
    sourceVersionReference,
  )};`;
  const renderedSnapshot = `export type HomebrewInventorySnapshotV1 = ${schemaType(
    snapshot.json,
    snapshotDefinitions,
    sourceVersionReference,
  )};`;
  const hashRevision = object(
    object(content.json.properties, "content properties").hashRevision,
    "hashRevision",
  ).const;
  const sourceFormat = object(
    object(content.json.properties, "content properties").sourceFormat,
    "sourceFormat",
  ).const;

  const errorCodes = strings(invalid.json.errorCodes, "invalid vector errorCodes");
  return `// Generated by typescript/scripts/generate.mts. Do not edit.\n// Source SHA-256: ${sourceDigest}\n\nexport const homebrewInventoryProtocolSourceSha256 =\n  ${JSON.stringify(sourceDigest)} as const;\n\nexport const homebrewInventoryProtocolSchemaIds = Object.freeze({\n  content: ${JSON.stringify(content.json.$id)},\n  metadata: ${JSON.stringify(metadata.json.$id)},\n  snapshot: ${JSON.stringify(snapshot.json.$id)},\n} as const);\n\nexport const homebrewInventoryHashRevision = ${JSON.stringify(hashRevision)} as const;\nexport const homebrewInventorySourceFormat = ${JSON.stringify(sourceFormat)} as const;\nexport const homebrewInventoryProtocolErrorCodes = Object.freeze(\n${typescriptValue(errorCodes)} as const,\n);\nexport type HomebrewInventoryProtocolErrorCode =\n  (typeof homebrewInventoryProtocolErrorCodes)[number];\n\nexport const homebrewInventoryProtocolLimits = Object.freeze(${typescriptValue(limits.json)} as const);\n\n${renderedContent}\n\n${renderedSourceVersions}\n\n${renderedMetadata}\n\n${renderedSnapshot}\n`;
}

const generated = `// biome-ignore-all format: generated source\n${renderGeneratedSource()}`;
const vectorCopies = {
  [vectorOutputs.golden]: readFileSync(sourcePaths.golden),
  [vectorOutputs.deviceAuthentication]: readFileSync(sourcePaths.deviceAuthentication),
  [vectorOutputs.invalid]: readFileSync(sourcePaths.invalid),
  [vectorOutputs.deviceAuthenticationInvalid]: readFileSync(
    sourcePaths.deviceAuthenticationInvalid,
  ),
  [vectorOutputs.deviceAuthenticationDuplicate]: readFileSync(
    sourcePaths.deviceAuthenticationDuplicate,
  ),
  [vectorOutputs.deviceEnrollmentSurrogate]: readFileSync(sourcePaths.deviceEnrollmentSurrogate),
  [vectorOutputs.deviceLifecycle]: readFileSync(sourcePaths.deviceLifecycle),
  [vectorOutputs.deviceLifecycleInvalid]: readFileSync(sourcePaths.deviceLifecycleInvalid),
  [vectorOutputs.deviceLifecycleDuplicate]: readFileSync(sourcePaths.deviceLifecycleDuplicate),
  [vectorOutputs.deviceLifecycleSurrogate]: readFileSync(sourcePaths.deviceLifecycleSurrogate),
  [vectorOutputs.effectivePolicy]: readFileSync(sourcePaths.effectivePolicy),
  [vectorOutputs.effectivePolicyInvalid]: readFileSync(sourcePaths.effectivePolicyInvalid),
  [vectorOutputs.duplicate]: readFileSync(sourcePaths.duplicate),
  [vectorOutputs.surrogate]: readFileSync(sourcePaths.surrogate),
};
if (process.argv.includes("--check")) {
  if (readFileSync(outputPath, "utf8") !== generated) {
    throw new Error(`Generated package source is stale at ${outputPath}; run pnpm generate`);
  }
  for (const [path, expected] of Object.entries(vectorCopies)) {
    if (!readFileSync(path).equals(expected)) {
      throw new Error(`Generated package source is stale at ${path}; run pnpm generate`);
    }
  }
} else {
  mkdirSync(resolve(typescriptRoot, "vectors"), { recursive: true });
  writeFileSync(outputPath, generated);
  for (const [path, content] of Object.entries(vectorCopies)) writeFileSync(path, content);
}
