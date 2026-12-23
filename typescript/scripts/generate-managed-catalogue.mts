import { createHash } from "node:crypto";

type Schema = {
  $id?: string;
  $ref?: string;
  const?: number;
  type?: string;
  items?: Schema;
  oneOf?: Schema[];
  enum?: string[];
  properties?: Record<string, Schema>;
  required?: string[];
};

type Language = "typescript" | "swift" | "go";
type Bindings = Record<Language, string>;
const capitalise = (key: string) => key.charAt(0).toUpperCase() + key.slice(1);
const goName = (key: string) => capitalise(key).replace(/Id$/u, "ID").replace(/Png$/u, "PNG");
const caseName = (value: string) => value.replace(/-([a-z])/gu, (_, c: string) => capitalise(c));
const quoted = (value: string) => JSON.stringify(value);

function schemaVersionOf(source: Record<string, unknown>): number {
  const version = (source.$defs as Record<string, Schema> | undefined)?.schemaVersion?.const;
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
    throw new Error("Unsupported managed catalogue schema version");
  }
  return version;
}

/**
 * Renders transport models. Bounds and strict ingress checks are separate from these models.
 * A later revision passes the earlier managed catalogue schemas as `bases`: a local definition
 * that is only a reference into one of them reuses that model instead of declaring a new one.
 */
export function renderManagedCatalogueBindings(
  source: Record<string, unknown>,
  ...bases: Record<string, unknown>[]
): Bindings {
  const defs = source.$defs as Record<string, Schema>;
  const version = schemaVersionOf(source);
  const typeName = (key: string) => `ManagedCatalogue${capitalise(key)}V${version}`;
  const basePrefix = (base: Record<string, unknown>) => `${String(base.$id)}#/$defs/`;
  const imported = new Map<number, Set<string>>();
  function baseFieldType(base: Record<string, unknown>, reference: string): Bindings {
    const baseDefs = base.$defs as Record<string, Schema>;
    const key = reference.slice(basePrefix(base).length);
    const ref = baseDefs[key];
    if (ref === undefined || !Object.hasOwn(baseDefs, key)) {
      throw new Error(`Unknown managed catalogue definition: ${reference}`);
    }
    if (key === "uuid") return fieldType({ type: "string" });
    if (ref.properties || ref.enum) {
      const baseVersion = schemaVersionOf(base);
      const name = `ManagedCatalogue${capitalise(key)}V${baseVersion}`;
      imported.set(baseVersion, (imported.get(baseVersion) ?? new Set()).add(name));
      return { typescript: name, swift: name, go: name };
    }
    return fieldType(ref);
  }
  function fieldType(field: Schema): Bindings {
    if (field.$ref !== undefined) {
      const prefix = "#/$defs/";
      if (!field.$ref.startsWith(prefix)) {
        throw new Error(`Unsupported managed catalogue reference: ${field.$ref}`);
      }
      const key = field.$ref.slice(prefix.length);
      const ref = defs[key];
      if (ref === undefined || !Object.hasOwn(defs, key)) {
        throw new Error(`Unknown managed catalogue definition: ${field.$ref}`);
      }
      if (key === "schemaVersion") {
        return { typescript: String(version), swift: "UInt64", go: "uint64" };
      }
      if (key === "localUser") {
        const name = "CatalogueLocalMacOSUserV1";
        return { typescript: name, swift: name, go: name };
      }
      if (ref.properties || ref.enum) {
        const name = typeName(key);
        return { typescript: name, swift: name, go: name };
      }
      if (key === "uuid") return fieldType({ type: "string" });
      const base = bases.find((candidate) => ref.$ref?.startsWith(basePrefix(candidate)));
      if (base !== undefined && ref.$ref !== undefined) return baseFieldType(base, ref.$ref);
      return fieldType(ref);
    }
    if (field.type === "array" && field.items) {
      const item = fieldType(field.items);
      return {
        typescript: `readonly ${item.typescript}[]`,
        swift: `[${item.swift}]`,
        go: `[]${item.go}`,
      };
    }
    if (field.type === "string") return { typescript: "string", swift: "String", go: "string" };
    if (field.type === "boolean") return { typescript: "boolean", swift: "Bool", go: "bool" };
    throw new Error(`Unsupported managed catalogue field: ${JSON.stringify(field)}`);
  }

  const declarations: Bindings[] = [];
  for (const [key, def] of Object.entries(defs)) {
    const name = typeName(key);
    if (def.enum) {
      declarations.push({
        typescript: `export type ${name} = ${def.enum.map(quoted).join(" | ")};`,
        swift: `public enum ${name}: String, Codable, Equatable, Sendable {\n${def.enum.map((v) => `  case ${caseName(v)} = ${quoted(v)}`).join("\n")}\n}`,
        go: `type ${name} string\n\nconst (\n${def.enum.map((v) => `\t${name}${capitalise(caseName(v))} ${name} = ${quoted(v)}`).join("\n")}\n)`,
      });
    } else if (def.properties) {
      const fields = Object.entries(def.properties).map(([key, schema]) => {
        const optional = !def.required?.includes(key);
        const nullable = schema.oneOf?.some((member) => member.type === "null") ?? false;
        if ((schema.oneOf && (!nullable || schema.oneOf.length !== 2)) || (optional && nullable)) {
          throw new Error(`Unsupported managed catalogue optional or nullable field: ${key}`);
        }
        const type = fieldType(schema.oneOf?.find((member) => member.type !== "null") ?? schema);
        return {
          key,
          optional,
          nullable,
          type,
          swiftType: `${type.swift}${optional || nullable ? "?" : ""}`,
        };
      });
      const swiftCoding = fields.some(({ optional, nullable }) => optional || nullable)
        ? `

  private enum CodingKeys: String, CodingKey {
${fields.map(({ key }) => `    case ${key}`).join("\n")}
  }

  public init(from decoder: any Decoder) throws {
    let values = try decoder.container(keyedBy: CodingKeys.self)
${fields
  .map(({ key, optional, swiftType, type }) =>
    optional
      ? `    ${key} = values.contains(.${key}) ? try values.decode(${type.swift}.self, forKey: .${key}) : nil`
      : `    ${key} = try values.decode(${swiftType}.self, forKey: .${key})`,
  )
  .join("\n")}
  }

  public func encode(to encoder: any Encoder) throws {
    var values = encoder.container(keyedBy: CodingKeys.self)
${fields.map(({ key, optional }) => `    try values.encode${optional ? "IfPresent" : ""}(${key}, forKey: .${key})`).join("\n")}
  }`
        : "";
      declarations.push({
        typescript: `export interface ${name} {\n${fields.map(({ key, optional, nullable, type }) => `  readonly ${key}${optional ? "?" : ""}: ${type.typescript}${nullable ? " | null" : ""};`).join("\n")}\n}`,
        swift: `public struct ${name}: Codable, Equatable, Sendable {\n${fields.map(({ key, swiftType }) => `  public let ${key}: ${swiftType}`).join("\n")}\n\n  public init(\n${fields.map(({ key, swiftType }) => `    ${key}: ${swiftType}`).join(",\n")}\n  ) {\n${fields.map(({ key }) => `    self.${key} = ${key}`).join("\n")}\n  }${swiftCoding}\n}`,
        go: `type ${name} struct {\n${fields.map(({ key, optional, nullable, type }) => `\t${goName(key)} ${optional || nullable ? "*" : ""}${type.go} \`json:"${key}${optional ? ",omitempty" : ""}"\``).join("\n")}\n}`,
      });
    }
  }
  // One base keeps the shape the published v2 fingerprint was taken over.
  const fingerprinted =
    bases.length === 0
      ? source
      : bases.length === 1
        ? { source, base: bases[0] }
        : { source, bases };
  const fp = createHash("sha256").update(JSON.stringify(fingerprinted)).digest("hex");
  const generatedBy = "typescript/scripts/generate-managed-catalogue.mts";
  const render = (language: Language) => declarations.map((model) => model[language]).join("\n\n");
  const baseImport = [...imported]
    .sort(([left], [right]) => left - right)
    .map(
      ([baseVersion, names]) =>
        `import type { ${[...names].sort().join(", ")} } from "./managed-catalogue-${baseVersion === 1 ? "" : `v${baseVersion}-`}generated.js";\n`,
    )
    .join("");
  return {
    typescript: `// biome-ignore-all format: generated source\n// Generated by ${generatedBy}. Do not edit.\n// schema-fingerprint: ${fp}\n\nimport type { CatalogueLocalMacOSUserV1 } from "./catalogue-generated.js";\n${baseImport}\n${render("typescript")}\n`,
    swift: `// Generated by ${generatedBy}. Do not edit.\n// schema-fingerprint: ${fp}\n\n${render("swift")}\n`,
    go: `// Code generated by ${generatedBy}. DO NOT EDIT.\n// schema-fingerprint: ${fp}\n\npackage catalogue\n\n${render("go")}\n`,
  };
}
