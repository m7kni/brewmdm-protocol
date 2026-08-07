import { createHash } from "node:crypto";

type Json = Record<string, unknown>;
type TrustRoot = {
  readonly id: string;
  readonly eligibility: "production" | "test-only";
  readonly publicKey: string;
};

function requireNumber(source: Json, name: string): number {
  const value = source[name];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error(`endpoint update limit ${name} must be a non-negative safe integer`);
  return value;
}

function requireSchema(source: Json, id: string, fields: readonly string[]) {
  if (source.$id !== id || source.type !== "object" || source.additionalProperties !== false)
    throw new Error(`unsupported endpoint update schema ${id}`);
  const required = source.required;
  if (
    !Array.isArray(required) ||
    required.length !== fields.length ||
    !fields.every((field) => required.includes(field))
  )
    throw new Error(`unsupported endpoint update schema fields for ${id}`);
}

function goName(name: string): string {
  return name
    .replaceAll(/(^|[^A-Za-z0-9])([A-Za-z0-9])/g, (_, __, character: string) =>
      character.toUpperCase(),
    )
    .replaceAll("Utf8", "UTF8")
    .replaceAll("Sha256", "SHA256")
    .replaceAll("MacOs", "MacOS");
}
function swiftInteger(value: number): string {
  return value.toLocaleString("en-US").replaceAll(",", "_");
}

function requireTrustRoot(value: unknown, role: string, maximumIDBytes: number): TrustRoot {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`unsupported endpoint update ${role} trust root`);
  const root = value as Json;
  if (
    Object.keys(root).length !== 3 ||
    typeof root.id !== "string" ||
    !/^[A-Za-z0-9._-]+$/u.test(root.id) ||
    Buffer.byteLength(root.id, "ascii") > maximumIDBytes ||
    (root.eligibility !== "production" && root.eligibility !== "test-only") ||
    typeof root.publicKey !== "string" ||
    !/^[A-Za-z0-9_-]+$/u.test(root.publicKey)
  )
    throw new Error(`unsupported endpoint update ${role} trust root`);
  const decoded = Buffer.from(root.publicKey, "base64url");
  if (
    decoded.byteLength !== 65 ||
    decoded[0] !== 4 ||
    decoded.toString("base64url") !== root.publicKey
  )
    throw new Error(`unsupported endpoint update ${role} trust root public key`);
  return { id: root.id, eligibility: root.eligibility, publicKey: root.publicKey };
}

function requireTrustRootRole(
  value: unknown,
  role: string,
  maximumIDBytes: number,
): { readonly active: TrustRoot; readonly overlap: readonly TrustRoot[] } {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`unsupported endpoint update ${role} trust roots`);
  const source = value as Json;
  if (Object.keys(source).length !== 2 || !("active" in source) || !Array.isArray(source.overlap))
    throw new Error(`unsupported endpoint update ${role} trust roots`);
  const active = requireTrustRoot(source.active, role, maximumIDBytes);
  const overlap = source.overlap.map((root) => requireTrustRoot(root, role, maximumIDBytes));
  const roots = [active, ...overlap];
  if (new Set(roots.map((root) => root.id)).size !== roots.length)
    throw new Error(`duplicate endpoint update ${role} trust root id`);
  if (new Set(roots.map((root) => root.publicKey)).size !== roots.length)
    throw new Error(`duplicate endpoint update ${role} trust root public key`);
  return { active, overlap };
}

function swiftTrustRoot(root: TrustRoot): string {
  return `EndpointUpdateTrustRootV1(id: ${JSON.stringify(root.id)}, eligibility: ${JSON.stringify(root.eligibility)}, publicKey: ${JSON.stringify(root.publicKey)})`;
}

function goTrustRoot(root: TrustRoot): string {
  return `{ID: ${JSON.stringify(root.id)}, Eligibility: ${JSON.stringify(root.eligibility)}, PublicKey: ${JSON.stringify(root.publicKey)}}`;
}

export function renderEndpointUpdateBindings(
  limits: Json,
  manifest: Json,
  rollback: Json,
  trustRoots: Json,
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  const manifestFields = [
    "schemaId",
    "protocolVersion",
    "manifestId",
    "projectTrustRootId",
    "packageIdentifier",
    "developerTeamIdentifier",
    "releaseVersion",
    "packageSizeBytes",
    "packageSha256",
    "compatibility",
    "channel",
    "rolloutRing",
    "rollbackFloor",
    "issuedAt",
    "expiresAt",
    "signature",
  ];
  const rollbackFields = [
    "schemaId",
    "protocolVersion",
    "directiveId",
    "rollbackTrustRootId",
    "fromManifestDigest",
    "toManifestDigest",
    "rollbackFloor",
    "issuedAt",
    "expiresAt",
    "signature",
  ];
  requireSchema(manifest, "urn:brewmdm:protocol:endpoint-update-manifest:v1", manifestFields);
  requireSchema(rollback, "urn:brewmdm:protocol:rollback-directive:v1", rollbackFields);
  const official = trustRoots.official as Json | undefined;
  if (
    trustRoots.formatVersion !== 1 ||
    !["production", "test-only"].includes(String(trustRoots.mode)) ||
    !Array.isArray(trustRoots.forks) ||
    official === undefined ||
    Object.keys(official).length !== 2
  )
    throw new Error("unsupported endpoint update trust roots");
  const maximumTrustRootIDBytes = requireNumber(limits, "trustRootIdAsciiBytes");
  const projectRelease = requireTrustRootRole(
    official.projectRelease,
    "project release",
    maximumTrustRootIDBytes,
  );
  const rollbackRoot = requireTrustRootRole(official.rollback, "rollback", maximumTrustRootIDBytes);
  const allRoots = [
    projectRelease.active,
    ...projectRelease.overlap,
    rollbackRoot.active,
    ...rollbackRoot.overlap,
  ];
  if (new Set(allRoots.map((root) => root.id)).size !== allRoots.length)
    throw new Error("endpoint update release and rollback root ids must be distinct");
  if (new Set(allRoots.map((root) => root.publicKey)).size !== allRoots.length)
    throw new Error("endpoint update release and rollback public keys must be distinct");
  if (
    projectRelease.active.eligibility !== trustRoots.mode ||
    rollbackRoot.active.eligibility !== trustRoots.mode
  )
    throw new Error("endpoint update active root eligibility must match artifact mode");
  const entries = Object.keys(limits).map((name) => [name, requireNumber(limits, name)] as const);
  const fingerprint = createHash("sha256")
    .update(JSON.stringify({ limits, manifest, rollback, trustRoots }))
    .digest("hex");
  const typescript = `// biome-ignore-all format: generated source\n// Generated by typescript/scripts/generate-endpoint-update.mts. Do not edit.\n// source-fingerprint: ${fingerprint}\n\nconst deepFreeze = <T>(value: T): T => {\n  if (value !== null && typeof value === "object") {\n    for (const child of Object.values(value)) deepFreeze(child);\n    Object.freeze(value);\n  }\n  return value;\n};\n\nexport const endpointUpdateLimitsV1 = deepFreeze(${JSON.stringify(limits, null, 2)} as const);\nexport const endpointUpdateTrustRootsV1 = deepFreeze(${JSON.stringify(trustRoots, null, 2)} as const);\n\nexport type EndpointUpdateRolloutRingV1 = "canary" | "general";\nexport type EndpointUpdateChannelV1 = "stable" | "beta";\nexport interface EndpointUpdateCompatibilityV1 { readonly minimumAgentVersion: string; readonly maximumAgentVersion: string; readonly minimumMacOSVersion: string; readonly maximumMacOSVersion: string; }\nexport interface EndpointUpdateManifestV1 { readonly schemaId: "urn:brewmdm:protocol:endpoint-update-manifest:v1"; readonly protocolVersion: 1; readonly manifestId: string; readonly projectTrustRootId: string; readonly packageIdentifier: string; readonly developerTeamIdentifier: string; readonly releaseVersion: string; readonly packageSizeBytes: number; readonly packageSha256: string; readonly compatibility: EndpointUpdateCompatibilityV1; readonly channel: EndpointUpdateChannelV1; readonly rolloutRing: EndpointUpdateRolloutRingV1; readonly rollbackFloor: number; readonly issuedAt: number; readonly expiresAt: number; readonly signature: string; }\nexport interface RollbackDirectiveV1 { readonly schemaId: "urn:brewmdm:protocol:rollback-directive:v1"; readonly protocolVersion: 1; readonly directiveId: string; readonly rollbackTrustRootId: string; readonly fromManifestDigest: string; readonly toManifestDigest: string; readonly rollbackFloor: number; readonly issuedAt: number; readonly expiresAt: number; readonly signature: string; }\n`;
  const projectReleaseRoots = [projectRelease.active, ...projectRelease.overlap];
  const rollbackRoots = [rollbackRoot.active, ...rollbackRoot.overlap];
  const swift = `// Generated by typescript/scripts/generate-endpoint-update.mts. Do not edit.\n// source-fingerprint: ${fingerprint}\n\nimport Foundation\n\npublic enum EndpointUpdateLimitsV1 {\n${entries.map(([name, value]) => `  public static let ${name} = ${swiftInteger(value)}`).join("\n")}\n}\npublic struct EndpointUpdateTrustRootV1: Equatable, Sendable { public let id: String; public let eligibility: String; public let publicKey: String }\npublic enum EndpointUpdateTrustRootsV1 {\n  public static let projectReleaseID = ${JSON.stringify(projectRelease.active.id)}\n  public static let projectReleasePublicKey = ${JSON.stringify(projectRelease.active.publicKey)}\n  public static let projectReleaseRoots = [${projectReleaseRoots.map(swiftTrustRoot).join(", ")}]\n  public static let rollbackID = ${JSON.stringify(rollbackRoot.active.id)}\n  public static let rollbackPublicKey = ${JSON.stringify(rollbackRoot.active.publicKey)}\n  public static let rollbackRoots = [${rollbackRoots.map(swiftTrustRoot).join(", ")}]\n}\npublic enum EndpointUpdateRolloutRingV1: String, Codable, Equatable, Sendable { case canary; case general }\npublic enum EndpointUpdateChannelV1: String, Codable, Equatable, Sendable { case stable; case beta }\npublic struct EndpointUpdateCompatibilityV1: Codable, Equatable, Sendable { public var minimumAgentVersion: String; public var maximumAgentVersion: String; public var minimumMacOSVersion: String; public var maximumMacOSVersion: String }\npublic struct EndpointUpdateManifestV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var manifestId: String; public var projectTrustRootId: String; public var packageIdentifier: String; public var developerTeamIdentifier: String; public var releaseVersion: String; public var packageSizeBytes: UInt64; public var packageSha256: String; public var compatibility: EndpointUpdateCompatibilityV1; public var channel: EndpointUpdateChannelV1; public var rolloutRing: EndpointUpdateRolloutRingV1; public var rollbackFloor: UInt64; public var issuedAt: UInt64; public var expiresAt: UInt64; public var signature: String }\npublic struct RollbackDirectiveV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var directiveId: String; public var rollbackTrustRootId: String; public var fromManifestDigest: String; public var toManifestDigest: String; public var rollbackFloor: UInt64; public var issuedAt: UInt64; public var expiresAt: UInt64; public var signature: String }\n`;
  const go = `// Code generated by typescript/scripts/generate-endpoint-update.mts. DO NOT EDIT.\n// source-fingerprint: ${fingerprint}\n\npackage endpointupdate\n\nconst (\n${entries.map(([name, value]) => `\tEndpointUpdateV1${goName(name)} uint64 = ${value}`).join("\n")}\n)\nconst (\n\tProjectReleaseTrustRootIDV1 = ${JSON.stringify(projectRelease.active.id)}\n\tProjectReleaseTrustRootPublicKeyV1 = ${JSON.stringify(projectRelease.active.publicKey)}\n\tRollbackTrustRootIDV1 = ${JSON.stringify(rollbackRoot.active.id)}\n\tRollbackTrustRootPublicKeyV1 = ${JSON.stringify(rollbackRoot.active.publicKey)}\n)\ntype TrustRootV1 struct { ID string; Eligibility string; PublicKey string }\nvar ProjectReleaseTrustRootsV1 = []TrustRootV1{${projectReleaseRoots.map(goTrustRoot).join(", ")}}\nvar RollbackTrustRootsV1 = []TrustRootV1{${rollbackRoots.map(goTrustRoot).join(", ")}}\ntype RolloutRingV1 string\nconst ( RolloutRingV1Canary RolloutRingV1 = "canary"; RolloutRingV1General RolloutRingV1 = "general" )\ntype ChannelV1 string\nconst ( ChannelV1Stable ChannelV1 = "stable"; ChannelV1Beta ChannelV1 = "beta" )\ntype CompatibilityV1 struct { MinimumAgentVersion string \`json:"minimumAgentVersion"\`; MaximumAgentVersion string \`json:"maximumAgentVersion"\`; MinimumMacOSVersion string \`json:"minimumMacOSVersion"\`; MaximumMacOSVersion string \`json:"maximumMacOSVersion"\` }\ntype ManifestV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint8 \`json:"protocolVersion"\`; ManifestID string \`json:"manifestId"\`; ProjectTrustRootID string \`json:"projectTrustRootId"\`; PackageIdentifier string \`json:"packageIdentifier"\`; DeveloperTeamIdentifier string \`json:"developerTeamIdentifier"\`; ReleaseVersion string \`json:"releaseVersion"\`; PackageSizeBytes uint64 \`json:"packageSizeBytes"\`; PackageSHA256 string \`json:"packageSha256"\`; Compatibility CompatibilityV1 \`json:"compatibility"\`; Channel ChannelV1 \`json:"channel"\`; RolloutRing RolloutRingV1 \`json:"rolloutRing"\`; RollbackFloor uint64 \`json:"rollbackFloor"\`; IssuedAt uint64 \`json:"issuedAt"\`; ExpiresAt uint64 \`json:"expiresAt"\`; Signature string \`json:"signature"\` }\ntype RollbackDirectiveV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint8 \`json:"protocolVersion"\`; DirectiveID string \`json:"directiveId"\`; RollbackTrustRootID string \`json:"rollbackTrustRootId"\`; FromManifestDigest string \`json:"fromManifestDigest"\`; ToManifestDigest string \`json:"toManifestDigest"\`; RollbackFloor uint64 \`json:"rollbackFloor"\`; IssuedAt uint64 \`json:"issuedAt"\`; ExpiresAt uint64 \`json:"expiresAt"\`; Signature string \`json:"signature"\` }\n`;
  const swiftWithRootMode = swift.replace(
    "public static let projectReleaseID",
    `public static let mode = ${JSON.stringify(trustRoots.mode)}; public static let projectReleaseID`,
  );
  const goWithRootMode = go.replace(
    "\tProjectReleaseTrustRootIDV1",
    `\tEndpointUpdateTrustRootsModeV1 = ${JSON.stringify(trustRoots.mode)}\n\tProjectReleaseTrustRootIDV1`,
  );
  return { typescript, swift: swiftWithRootMode, go: goWithRootMode };
}
