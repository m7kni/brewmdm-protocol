import { createHash } from "node:crypto";

type Json = Record<string, unknown>;
type Binding = { typescript: string; swift: string; go: string };
type Field = { key: string; type: Binding; optional?: boolean };

const families = [
  {
    key: "patcherProgressReceipt",
    name: "PatcherProgressReceiptV1",
    evidence: "patcherProgressEvidence",
    evidenceName: "PatcherProgressEvidenceV1",
    observed: "observedProgress",
    fact: "stage",
  },
  {
    key: "pendingAppReceipt",
    name: "PendingAppReceiptV1",
    evidence: "pendingAppEvidence",
    evidenceName: "PendingAppEvidenceV1",
    observed: "observedProcess",
    fact: "runningState",
  },
] as const;
const limitNames = [
  "formatVersion",
  "bundleIdentifierUtf8Bytes",
  "patcherReleaseAsciiBytes",
  "teamIdentifierAsciiBytes",
];
const ref = (key: string) => `#/$defs/${key}`;
const quote = (value: string) => JSON.stringify(value);
const upper = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);
const goField = (value: string) => upper(value).replace(/Id$/, "ID");
const camel = (value: string) => value.replace(/-([a-z])/g, (_, letter: string) => upper(letter));

function object(value: unknown, label: string): Json {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`unsupported app observation ${label}`);
  }
  return value as Json;
}

function shape(defs: Json, key: string, members: string[]): Json {
  const model = object(defs[key], key);
  const props = object(model.properties, `${key} properties`);
  const required = model.required;
  if (
    model.type !== "object" ||
    model.additionalProperties !== false ||
    Object.keys(props).length !== members.length ||
    !members.every((field) => Object.hasOwn(props, field)) ||
    !Array.isArray(required) ||
    required.length !== members.length ||
    !members.every((field) => required.includes(field))
  ) {
    throw new Error(`unsupported app observation shape: ${key}`);
  }
  return props;
}

function union(model: Json, keys: readonly string[], label: string) {
  if (JSON.stringify(model.oneOf) !== JSON.stringify(keys.map((key) => ({ $ref: ref(key) })))) {
    throw new Error(`unsupported app observation union: ${label}`);
  }
}

function stringEnum(name: string, values: unknown): Binding {
  if (
    !Array.isArray(values) ||
    values.length === 0 ||
    new Set(values).size !== values.length ||
    !values.every((value) => typeof value === "string" && /^[a-z]+(?:-[a-z]+)*$/.test(value))
  ) {
    throw new Error(`unsupported app observation enum: ${name}`);
  }
  return {
    typescript: `export type ${name} = ${values.map(quote).join(" | ")};`,
    swift: `public enum ${name}: String, Codable, Equatable, Sendable {\n${values.map((v) => `  case ${camel(v)} = ${quote(v)}`).join("\n")}\n}`,
    go: `type ${name} string\n\nconst (\n${values.map((v) => `\t${name}${upper(camel(v))} ${name} = ${quote(v)}`).join("\n")}\n)`,
  };
}

const named = (name: string): Binding => ({ typescript: name, swift: name, go: name });
const text: Binding = { typescript: "string", swift: "String", go: "string" };
const seconds: Binding = { typescript: "number", swift: "UInt64", go: "uint64" };

function model(name: string, fields: Field[]): Binding {
  return {
    typescript: `export interface ${name} {\n${fields.map(({ key, type }) => `  readonly ${key}: ${type.typescript};`).join("\n")}\n}`,
    swift: `public struct ${name}: Codable, Equatable, Sendable {\n${fields.map(({ key, type, optional }) => `  public let ${key}: ${type.swift}${optional ? "?" : ""}`).join("\n")}\n\n  public init(\n${fields.map(({ key, type, optional }) => `    ${key}: ${type.swift}${optional ? "? = nil" : ""}`).join(",\n")}\n  ) {\n${fields.map(({ key }) => `    self.${key} = ${key}`).join("\n")}\n  }\n}`,
    go: `type ${name} struct {\n${fields.map(({ key, type, optional }) => `\t${goField(key)} ${optional ? "*" : ""}${type.go} \`json:"${key}${optional ? ",omitempty" : ""}"\``).join("\n")}\n}`,
  };
}

/** Render the v2 patcher receipt, which adds the installed app's signature to the v1 members. */
function renderPatcherReceiptV2(schema: Json): Binding[] {
  if (
    schema.$id !== "urn:brewmdm:protocol:app-observation-receipts:v2" ||
    schema.$ref !== ref("patcherProgressReceipt")
  ) {
    throw new Error("unsupported app observation v2 schema");
  }
  const defs = object(schema.$defs, "v2 definitions");
  const v1 = (key: string) => `urn:brewmdm:protocol:app-observation-receipts:v1${ref(key)}`;
  const refs = {
    scopeId: v1("scopeId"),
    bundleIdentifier: v1("bundleIdentifier"),
    expectedPatcherRelease: v1("expectedPatcherRelease"),
    sampledAt: v1("unixSeconds"),
    evidence: v1("patcherProgressEvidence"),
    installedSignature: ref("installedSignature"),
  };
  const props = shape(defs, "patcherProgressReceipt", [
    "schemaId",
    "protocolVersion",
    ...Object.keys(refs),
  ]);
  for (const [field, target] of Object.entries(refs)) {
    if (object(props[field], field).$ref !== target) {
      throw new Error(`unsupported app observation v2 field: ${field}`);
    }
  }
  const id = object(props.schemaId, "schemaId").const;
  const version = object(props.protocolVersion, "protocolVersion").const;
  if (id !== "urn:brewmdm:protocol:patcher-progress-receipt:v2" || version !== 2) {
    throw new Error("unsupported app observation v2 identity");
  }
  const branches = [
    ["signedByTeam", ["result", "teamIdentifier"]],
    ["unsigned", ["result"]],
    ["unreadable", ["result"]],
  ] as const;
  union(
    object(defs.installedSignature, "installedSignature"),
    branches.map(([key]) => key),
    "installedSignature",
  );
  const results = branches.map(
    ([key, members]) => object(shape(defs, key, [...members]).result, key).const,
  );
  if (JSON.stringify(results) !== JSON.stringify(["signed", "unsigned", "unreadable"])) {
    throw new Error("unsupported app observation signature results");
  }
  return [
    {
      typescript: `export const patcherProgressReceiptSchemaIdV2 = ${quote(id)};\nexport const patcherProgressReceiptV2ProtocolVersion = ${version};`,
      swift: `public let patcherProgressReceiptSchemaIdV2 = ${quote(id)}\npublic let patcherProgressReceiptV2ProtocolVersion: UInt64 = ${version}`,
      go: `const (\n\tPatcherProgressReceiptSchemaIDV2 = ${quote(id)}\n\tPatcherProgressReceiptV2ProtocolVersion = ${version}\n)`,
    },
    stringEnum("InstalledSignatureResultV2", results),
    {
      ...model("InstalledSignatureV2", [
        { key: "result", type: named("InstalledSignatureResultV2") },
        { key: "teamIdentifier", type: text, optional: true },
      ]),
      typescript: `export type InstalledSignatureV2 =\n  | { readonly result: "signed"; readonly teamIdentifier: string }\n  | { readonly result: "unsigned" }\n  | { readonly result: "unreadable" };`,
    },
    model("PatcherProgressReceiptV2", [
      {
        key: "schemaId",
        type: { ...text, typescript: "typeof patcherProgressReceiptSchemaIdV2" },
      },
      {
        key: "protocolVersion",
        type: { ...seconds, typescript: "typeof patcherProgressReceiptV2ProtocolVersion" },
      },
      { key: "scopeId", type: text },
      { key: "bundleIdentifier", type: text },
      { key: "expectedPatcherRelease", type: text },
      { key: "sampledAt", type: seconds },
      { key: "evidence", type: named("PatcherProgressEvidenceV1") },
      { key: "installedSignature", type: named("InstalledSignatureV2") },
    ]),
  ];
}

/** Render transport models, not ingress validators. */
export function renderAppObservationReceiptsBindings(
  limits: Json,
  schema: Json,
  schemaV2: Json,
): Binding {
  if (
    Object.keys(limits).length !== limitNames.length ||
    limitNames.some((key) => {
      const value = limits[key];
      return typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0;
    })
  ) {
    throw new Error("unsupported app observation limits");
  }
  if (schema.$id !== "urn:brewmdm:protocol:app-observation-receipts:v1") {
    throw new Error("unsupported app observation schema");
  }
  union(
    schema,
    families.map(({ key }) => key),
    "receipts",
  );
  const defs = object(schema.$defs, "definitions");
  const resultName = "AppObservationResultV1";
  const branches = ["observed", "stale", "unknown"];
  const shared = [
    ["staleEvidence", ["result", "observedAt"], "stale"],
    ["unknownEvidence", ["result"], "unknown"],
  ] as const;
  for (const [key, members, result] of shared) {
    const props = shape(defs, key, [...members]);
    if (
      object(props.result, key).const !== result ||
      (key === "staleEvidence" && object(props.observedAt, key).$ref !== ref("unixSeconds"))
    ) {
      throw new Error(`unsupported app observation branch: ${key}`);
    }
  }

  const declarations = [stringEnum(resultName, branches)];
  for (const family of families) {
    const { key, name, evidence, evidenceName, observed, fact } = family;
    const factName = fact === "stage" ? "PatcherProgressStageV1" : "PendingAppRunningStateV1";
    union(
      object(defs[evidence], evidence),
      [observed, "staleEvidence", "unknownEvidence"],
      evidence,
    );
    const observedProps = shape(defs, observed, ["result", "observedAt", fact]);
    if (
      object(observedProps.result, observed).const !== branches[0] ||
      object(observedProps.observedAt, observed).$ref !== ref("unixSeconds")
    ) {
      throw new Error(`unsupported app observation branch: ${observed}`);
    }
    declarations.push(stringEnum(factName, object(observedProps[fact], fact).enum));
    declarations.push({
      ...model(evidenceName, [
        { key: "result", type: named(resultName) },
        { key: "observedAt", type: seconds, optional: true },
        { key: fact, type: named(factName), optional: true },
      ]),
      typescript: `export type ${evidenceName} =\n  | { readonly result: "observed"; readonly observedAt: number; readonly ${fact}: ${factName} }\n  | { readonly result: "stale"; readonly observedAt: number }\n  | { readonly result: "unknown" };`,
    });

    const refs = {
      protocolVersion: "protocolVersion",
      scopeId: "scopeId",
      bundleIdentifier: "bundleIdentifier",
      ...(fact === "stage" ? { expectedPatcherRelease: "expectedPatcherRelease" } : {}),
      sampledAt: "unixSeconds",
      evidence,
    };
    const props = shape(defs, key, ["schemaId", ...Object.keys(refs)]);
    const id = object(props.schemaId, key).const;
    if (typeof id !== "string" || !/^urn:brewmdm:protocol:[a-z-]+:v1$/.test(id)) {
      throw new Error(`unsupported app observation identity: ${key}`);
    }
    const tsID = `${key}SchemaIdV1`;
    declarations.push({
      typescript: `export const ${tsID} = ${quote(id)};`,
      swift: `public let ${tsID} = ${quote(id)}`,
      go: `const ${upper(key)}SchemaIDV1 = ${quote(id)}`,
    });
    declarations.push(
      model(name, [
        { key: "schemaId", type: { ...text, typescript: `typeof ${tsID}` } },
        ...Object.entries(refs).map(([field, target]) => {
          if (object(props[field], `${key}.${field}`).$ref !== ref(target)) {
            throw new Error(`unsupported app observation field: ${key}.${field}`);
          }
          const type =
            field === "evidence"
              ? named(evidenceName)
              : field === "protocolVersion"
                ? { ...seconds, typescript: "typeof appObservationReceiptsLimitsV1.formatVersion" }
                : target === "unixSeconds"
                  ? seconds
                  : text;
          return { key: field, type };
        }),
      ]),
    );
  }

  declarations.push(...renderPatcherReceiptV2(schemaV2));

  const fingerprint = createHash("sha256")
    .update(JSON.stringify({ limits, schema, schemaV2 }))
    .digest("hex");
  const source = "typescript/scripts/generate-app-observation-receipts.mts";
  return {
    typescript: `// biome-ignore-all format: generated source\n// Generated by ${source}. Do not edit.\n// source-fingerprint: ${fingerprint}\n\nexport const appObservationReceiptsLimitsV1 = Object.freeze(${JSON.stringify(limits, null, 2)} as const);\n\n${declarations.map(({ typescript }) => typescript).join("\n\n")}\n`,
    swift: `// Generated by ${source}. Do not edit.\n// source-fingerprint: ${fingerprint}\n\npublic enum AppObservationReceiptsLimitsV1 {\n${limitNames.map((key) => `  public static let ${key}: UInt64 = ${limits[key]}`).join("\n")}\n}\n\n${declarations.map(({ swift }) => swift).join("\n\n")}\n`,
    go: `// Code generated by ${source}. DO NOT EDIT.\n// source-fingerprint: ${fingerprint}\n\npackage appobservation\n\nconst (\n${limitNames.map((key) => `\tAppObservationReceiptsV1${upper(key)} = ${limits[key]}`).join("\n")}\n)\n\n${declarations.map(({ go }) => go).join("\n\n")}\n`,
  };
}
