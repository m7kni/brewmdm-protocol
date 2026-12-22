import { createHash } from "node:crypto";

type Json = Record<string, unknown>;
type Binding = { typescript: string; swift: string; go: string };
type RecordShape = { key: string; name: string; fields: Record<string, string | [string]> };

const limitNames = [
  "formatVersion",
  "filesPerScope",
  "pathAsciiBytes",
  "rootAsciiBytes",
  "fileSizeBytes",
  "scopesPerPage",
  "scopePageBytes",
];
// A string names the schema definition of a member. A one-item tuple is a list of that definition.
const records: RecordShape[] = [
  {
    key: "definitionFile",
    name: "DefinitionFileV1",
    fields: { path: "path", size: "fileSize", sha256: "sha256" },
  },
  {
    key: "definitionFileReceipt",
    name: "DefinitionFileReceiptV1",
    fields: {
      schemaId: "schemaId",
      protocolVersion: "protocolVersion",
      scopeId: "identifier",
      attemptId: "identifier",
      observedAt: "unixSeconds",
      files: ["definitionFile"],
    },
  },
  {
    key: "definitionFileScope",
    name: "DefinitionFileScopeV1",
    fields: {
      scopeId: "identifier",
      itemId: "identifier",
      attemptId: "identifier",
      kind: "kind",
      root: "root",
      paths: ["path"],
      issuedAt: "unixSeconds",
    },
  },
  {
    key: "definitionFileScopePage",
    name: "DefinitionFileScopePageV1",
    fields: {
      schemaId: "schemaId",
      protocolVersion: "protocolVersion",
      scopes: ["definitionFileScope"],
      nextAfter: "cursor",
    },
  },
];
const text: Binding = { typescript: "string", swift: "String", go: "string" };
const unsigned: Binding = { typescript: "number", swift: "UInt64", go: "uint64" };
const types: Record<string, Binding> = {
  protocolVersion: { ...unsigned, typescript: "typeof definitionFilesLimitsV1.formatVersion" },
  identifier: text,
  cursor: { typescript: "string | null", swift: "String?", go: "*string" },
  unixSeconds: unsigned,
  root: text,
  path: text,
  fileSize: unsigned,
  sha256: text,
};
const ref = (key: string) => `#/$defs/${key}`;
const quote = (value: string) => JSON.stringify(value);
const upper = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);
const goField = (value: string) =>
  upper(value)
    .replace(/Id$/, "ID")
    .replace(/^Sha256$/, "SHA256");

function object(value: unknown, label: string): Json {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`unsupported definition files ${label}`);
  }
  return value as Json;
}

function constant(value: unknown, label: string, pattern: RegExp): string {
  const found = object(value, label).const;
  if (typeof found !== "string" || !pattern.test(found)) {
    throw new Error(`unsupported definition files constant: ${label}`);
  }
  return found;
}

function members(defs: Json, { key, fields }: RecordShape): Json {
  const model = object(defs[key], key);
  const props = object(model.properties, `${key} properties`);
  const names = Object.keys(fields);
  if (
    model.type !== "object" ||
    model.additionalProperties !== false ||
    JSON.stringify(Object.keys(props)) !== JSON.stringify(names) ||
    JSON.stringify(model.required) !== JSON.stringify(names)
  ) {
    throw new Error(`unsupported definition files shape: ${key}`);
  }
  return props;
}

function swiftModel(name: string, fields: [string, Binding][]): string {
  const lines = [
    `public struct ${name}: Codable, Equatable, Sendable {`,
    ...fields.map(([key, type]) => `  public let ${key}: ${type.swift}`),
    "",
    "  public init(",
    fields.map(([key, type]) => `    ${key}: ${type.swift}`).join(",\n"),
    "  ) {",
    ...fields.map(([key]) => `    self.${key} = ${key}`),
    "  }",
  ];
  // Synthesised encoding would drop a nil member that the wire requires as null.
  if (fields.some(([, type]) => type.swift.endsWith("?"))) {
    lines.push(
      "",
      "  private enum CodingKeys: String, CodingKey {",
      ...fields.map(([key]) => `    case ${key}`),
      "  }",
      "",
      "  public init(from decoder: any Decoder) throws {",
      "    let values = try decoder.container(keyedBy: CodingKeys.self)",
      ...fields.map(
        ([key, type]) => `    ${key} = try values.decode(${type.swift}.self, forKey: .${key})`,
      ),
      "  }",
      "",
      "  public func encode(to encoder: any Encoder) throws {",
      "    var values = encoder.container(keyedBy: CodingKeys.self)",
      ...fields.map(([key]) => `    try values.encode(${key}, forKey: .${key})`),
      "  }",
    );
  }
  return [...lines, "}"].join("\n");
}

/** Render transport models, not ingress validators. */
export function renderDefinitionFilesBindings(limits: Json, schema: Json): Binding {
  if (
    JSON.stringify(Object.keys(limits)) !== JSON.stringify(limitNames) ||
    Object.values(limits).some(
      (value) => typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0,
    )
  ) {
    throw new Error("unsupported definition files limits");
  }
  if (
    schema.$id !== "urn:brewmdm:protocol:definition-files:v1" ||
    JSON.stringify(schema.oneOf) !==
      JSON.stringify([
        { $ref: ref("definitionFileReceipt") },
        { $ref: ref("definitionFileScopePage") },
      ])
  ) {
    throw new Error("unsupported definition files schema");
  }
  const defs = object(schema.$defs, "definitions");
  const declarations: Binding[] = [];
  const declareConstant = (typescript: string, go: string, value: string) =>
    declarations.push({
      typescript: `export const ${typescript} = ${quote(value)};`,
      swift: `public let ${typescript} = ${quote(value)}`,
      go: `const ${go} = ${quote(value)}`,
    });

  for (const record of records) {
    const props = members(defs, record);
    const fields = Object.entries(record.fields).map(([field, target]): [string, Binding] => {
      const label = `${record.key}.${field}`;
      if (target === "schemaId") {
        const id = constant(props[field], label, /^urn:brewmdm:protocol:[a-z-]+:v1$/);
        declareConstant(`${record.key}SchemaIdV1`, `${upper(record.key)}SchemaIDV1`, id);
        return [field, { ...text, typescript: `typeof ${record.key}SchemaIdV1` }];
      }
      if (target === "kind") {
        const kind = constant(props[field], label, /^[a-z]+(?:-[a-z]+)*$/);
        declareConstant("definitionFilesScopeKindV1", "DefinitionFilesScopeKindV1", kind);
        return [field, { ...text, typescript: "typeof definitionFilesScopeKindV1" }];
      }
      const list = Array.isArray(target);
      const key = Array.isArray(target) ? target[0] : target;
      const property = object(props[field], label);
      const referenced = list ? object(property.items, label) : property;
      if ((list && property.type !== "array") || referenced.$ref !== ref(key)) {
        throw new Error(`unsupported definition files field: ${label}`);
      }
      const nested = records.find((candidate) => candidate.key === key)?.name;
      const type = nested ? { typescript: nested, swift: nested, go: nested } : types[key];
      if (!type) throw new Error(`unmapped definition files field: ${label}`);
      if (!list) return [field, type];
      return [
        field,
        {
          typescript: `readonly ${type.typescript}[]`,
          swift: `[${type.swift}]`,
          go: `[]${type.go}`,
        },
      ];
    });
    declarations.push({
      typescript: `export interface ${record.name} {\n${fields.map(([key, type]) => `  readonly ${key}: ${type.typescript};`).join("\n")}\n}`,
      swift: swiftModel(record.name, fields),
      go: `type ${record.name} struct {\n${fields.map(([key, type]) => `\t${goField(key)} ${type.go} \`json:"${key}"\``).join("\n")}\n}`,
    });
  }

  const fingerprint = createHash("sha256").update(JSON.stringify({ limits, schema })).digest("hex");
  const source = "typescript/scripts/generate-definition-files.mts";
  return {
    typescript: `// biome-ignore-all format: generated source\n// Generated by ${source}. Do not edit.\n// source-fingerprint: ${fingerprint}\n\nexport const definitionFilesLimitsV1 = Object.freeze(${JSON.stringify(limits, null, 2)} as const);\n\n${declarations.map(({ typescript }) => typescript).join("\n\n")}\n`,
    swift: `// Generated by ${source}. Do not edit.\n// source-fingerprint: ${fingerprint}\n\npublic enum DefinitionFilesLimitsV1 {\n${limitNames.map((key) => `  public static let ${key}: UInt64 = ${limits[key]}`).join("\n")}\n}\n\n${declarations.map(({ swift }) => swift).join("\n\n")}\n`,
    go: `// Code generated by ${source}. DO NOT EDIT.\n// source-fingerprint: ${fingerprint}\n\npackage definitionfiles\n\nconst (\n${limitNames.map((key) => `\tDefinitionFilesV1${upper(key)} = ${limits[key]}`).join("\n")}\n)\n\n${declarations.map(({ go }) => go).join("\n\n")}\n`,
  };
}
