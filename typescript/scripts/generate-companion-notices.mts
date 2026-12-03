import { createHash } from "node:crypto";

type Json = Record<string, unknown>;
type Binding = { typescript: string; swift: string; go: string };

const schemaID = "urn:brewmdm:protocol:companion-notices:v1";
const catalogueID = "urn:brewmdm:protocol:catalogue-request:v1";
const packetKeys = ["queryRequest", "queryResponse", "receiptRequest", "receiptResponse"];
const modelKeys = [...packetKeys, "message", "pendingChanges", "osUpdate", "operation", "receipt"];
const enumNames: Record<string, string> = {
  event: "ReceiptEvent",
  osUpdateState: "OSUpdateState",
  action: "OperationAction",
  packageKind: "PackageKind",
  state: "OperationState",
};

const capitalise = (name: string) => name.charAt(0).toUpperCase() + name.slice(1);
const goName = (name: string) =>
  capitalise(name)
    .replaceAll(/Os(?=[A-Z])/g, "OS")
    .replace(/Id$/, "ID");
const typeName = (name: string) => `CompanionNotices${goName(name)}V1`;
const wireRef = (name: string) => `#/$defs/${name}`;
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const quoted = (value: string) => JSON.stringify(value);
const swiftCase = (wire: string) =>
  wire.replace(/-([a-z])/g, (_, letter: string) => capitalise(letter));

function object(value: unknown, label: string): Json {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`unsupported companion notices ${label}`);
  }
  return value as Json;
}

const text: Binding = { typescript: "string", swift: "String", go: "string" };
const version: Binding = {
  typescript: "typeof companionNoticesLimitsV1.formatVersion",
  swift: "UInt64",
  go: "uint64",
};
const localUser: Binding = {
  typescript: "CatalogueLocalMacOSUserV1",
  swift: "CatalogueLocalMacOSUserV1",
  go: "catalogue.CatalogueLocalMacOSUserV1",
};

function propertyType(property: Json, label: string, enumType?: string): Binding {
  const ref = property.$ref;
  if (ref === wireRef("schemaVersion")) return version;
  if (ref === wireRef("localUser")) return localUser;
  if (
    ref === wireRef("uuid") ||
    ref === wireRef("utcTimestamp") ||
    ref === `${catalogueID}#/$defs/packageIdentity`
  )
    return text;
  const model = modelKeys.find((key) => wireRef(key) === ref);
  if (model !== undefined) {
    const name = typeName(model);
    return { typescript: name, swift: name, go: name };
  }
  if (enumType !== undefined) return { typescript: enumType, swift: enumType, go: enumType };
  if (property.type === "string") return text;
  if (property.type === "boolean") return { typescript: "boolean", swift: "Bool", go: "bool" };
  if (property.type === "array") {
    const item = propertyType(object(property.items, label), label);
    return {
      typescript: `readonly ${item.typescript}[]`,
      swift: `[${item.swift}]`,
      go: `[]${item.go}`,
    };
  }
  throw new Error(`unsupported companion notices property type: ${label}`);
}

function renderModel(
  name: string,
  fields: { key: string; type: Binding; nullable: boolean }[],
): Binding {
  const swiftFields = fields.map(
    ({ key, type, nullable }) => `  public let ${key}: ${type.swift}${nullable ? "?" : ""}`,
  );
  const parameters = fields.map(
    ({ key, type, nullable }) => `    ${key}: ${type.swift}${nullable ? "?" : ""}`,
  );
  const assignments = fields.map(({ key }) => `    self.${key} = ${key}`);
  const hasNullable = fields.some(({ nullable }) => nullable);
  const swiftCoding = hasNullable
    ? `

  private enum CodingKeys: String, CodingKey {
${fields.map(({ key }) => `    case ${key}`).join("\n")}
  }

  public init(from decoder: any Decoder) throws {
    let values = try decoder.container(keyedBy: CodingKeys.self)
${fields.map(({ key, type, nullable }) => `    ${key} = try values.decode(${type.swift}${nullable ? "?" : ""}.self, forKey: .${key})`).join("\n")}
  }

  public func encode(to encoder: any Encoder) throws {
    var values = encoder.container(keyedBy: CodingKeys.self)
${fields.map(({ key }) => `    try values.encode(${key}, forKey: .${key})`).join("\n")}
  }`
    : "";
  return {
    typescript: `export interface ${name} {\n${fields.map(({ key, type, nullable }) => `  readonly ${key}: ${type.typescript}${nullable ? " | null" : ""};`).join("\n")}\n}`,
    swift: `public struct ${name}: Codable, Equatable, Sendable {\n${swiftFields.join("\n")}\n\n  public init(\n${parameters.join(",\n")}\n  ) {\n${assignments.join("\n")}\n  }${swiftCoding}\n}`,
    go: `type ${name} struct {\n${fields.map(({ key, type, nullable }) => `\t${goName(key)} ${nullable ? "*" : ""}${type.go} \`json:"${key}"\``).join("\n")}\n}`,
  };
}

function renderEnum(name: string, values: string[]): Binding {
  return {
    typescript: `export type ${name} = ${values.map(quoted).join(" | ")};`,
    swift: `public enum ${name}: String, Codable, Equatable, Sendable {\n${values.map((value) => `  case ${swiftCase(value)} = ${quoted(value)}`).join("\n")}\n}`,
    go: `type ${name} string\n\nconst (\n${values.map((value) => `\t${name}${capitalise(swiftCase(value))} ${name} = ${quoted(value)}`).join("\n")}\n)`,
  };
}

/** Renders wire models only. Strict byte ingress and cross-field checks belong to the raw decoders. */
export function renderCompanionNoticesBindings(limits: Json, schema: Json): Binding {
  const entries = Object.entries(limits);
  if (
    !Object.hasOwn(limits, "formatVersion") ||
    entries.some(
      ([key, value]) =>
        !/^[a-z][a-zA-Z0-9]*$/.test(key) ||
        typeof value !== "number" ||
        !Number.isSafeInteger(value) ||
        value <= 0,
    )
  )
    throw new Error("unsupported companion notices limits");

  const defs = object(schema.$defs, "definitions");
  if (
    schema.$id !== schemaID ||
    !same(
      schema.oneOf,
      packetKeys.map((key) => ({ $ref: wireRef(key) })),
    ) ||
    object(defs.schemaVersion, "version").type !== "integer" ||
    object(defs.localUser, "localUser").$ref !== `${catalogueID}#/$defs/localUser` ||
    object(defs.uuid, "uuid").$ref !== `${catalogueID}#/$defs/uuid` ||
    object(defs.utcTimestamp, "timestamp").type !== "string"
  )
    throw new Error("unsupported companion notices schema");

  const enums = new Map<string, Binding>();
  const models = modelKeys.map((key) => {
    const model = object(defs[key], key);
    const properties = Object.entries(object(model.properties, key));
    const required = model.required;
    if (
      model.type !== "object" ||
      model.additionalProperties !== false ||
      !Array.isArray(required) ||
      required.length !== properties.length ||
      !properties.every(([field]) => required.includes(field))
    )
      throw new Error(`unsupported companion notices object: ${key}`);
    return renderModel(
      typeName(key),
      properties.map(([field, value]) => {
        const label = `${key}.${field}`;
        let property = object(value, label);
        let nullable = false;
        if (same(property.type, ["string", "null"])) {
          property = { type: "string" };
          nullable = true;
        } else if (Array.isArray(property.oneOf) && property.oneOf.length === 2) {
          const options = property.oneOf.map((option) => object(option, label));
          if (options.filter(({ type }) => type === "null").length !== 1) {
            throw new Error(`unsupported companion notices union: ${label}`);
          }
          property = options.find(({ type }) => type !== "null") as Json;
          nullable = true;
        }
        let enumType: string | undefined;
        if (Array.isArray(property.enum)) {
          const enumName = enumNames[field];
          const values = property.enum;
          if (
            !enumName ||
            !values.length ||
            !values.every((item) => typeof item === "string" && /^[a-z]+(?:-[a-z]+)*$/.test(item))
          ) {
            throw new Error(`unsupported companion notices enum: ${label}`);
          }
          enumType = typeName(enumName);
          if (enums.has(enumType)) throw new Error(`duplicate companion notices enum: ${enumType}`);
          enums.set(enumType, renderEnum(enumType, values));
        }
        return { key: field, type: propertyType(property, label, enumType), nullable };
      }),
    );
  });

  const fingerprint = createHash("sha256").update(JSON.stringify({ limits, schema })).digest("hex");
  const source = `typescript/scripts/generate-companion-notices.mts`;
  const declarations = [...enums.values(), ...models];
  return {
    typescript: `// biome-ignore-all format: generated source\n// Generated by ${source}. Do not edit.\n// source-fingerprint: ${fingerprint}\n\nimport type { CatalogueLocalMacOSUserV1 } from "./catalogue-generated.js";\n\nexport const companionNoticesLimitsV1 = Object.freeze(${JSON.stringify(limits, null, 2)} as const);\n\n${declarations.map(({ typescript }) => typescript).join("\n\n")}\n`,
    swift: `// Generated by ${source}. Do not edit.\n// source-fingerprint: ${fingerprint}\n\npublic enum CompanionNoticesLimitsV1 {\n${entries.map(([key, value]) => `  public static let ${key}: UInt64 = ${value}`).join("\n")}\n}\n\n${declarations.map(({ swift }) => swift).join("\n\n")}\n`,
    go: `// Code generated by ${source}. DO NOT EDIT.\n// source-fingerprint: ${fingerprint}\n\npackage companionnotices\n\nimport "github.com/m7kni/brewmdm-protocol/go/catalogue"\n\nconst (\n${entries.map(([key, value]) => `\tCompanionNoticesV1${goName(key)} = ${value}`).join("\n")}\n)\n\n${declarations.map(({ go }) => go).join("\n\n")}\n`,
  };
}
