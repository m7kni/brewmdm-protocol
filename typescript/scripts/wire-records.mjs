// Map each closed schema member to the existing native value type. A new member requires a mapping.
const types = {
  schemaId: "string",
  deviceId: "string",
  keyId: "string",
  readerCapabilities: "[]string",
  scriptId: "string",
  sourceId: "string",
  scriptRevision: "uint64",
  purpose: "string",
  interpreter: "string",
  executionContext: "string",
  body: "string",
  schedule: "ManagedScriptScheduleV1",
  runLimits: "ManagedScriptRunLimitsV1",
  attribute: "ManagedScriptAttributeV1",
  trigger: "string",
  expiresAt: "uint64",
  schemaRevision: "string",
  formulae: "EffectivePolicySectionV2",
  casks: "EffectivePolicySectionV2",
  forbiddenLicences: "[]string",
  forbiddenPackages: "[]EffectivePolicyBundleV2PackageReference",
  allowedTaps: "[]string",
  administratorContact: "EffectivePolicyBundleV2AdministratorContact",
  upgradeSafety: "EffectivePolicyBundleV2UpgradeSafety",
  versionLockAssignment: "VersionLockAssignmentV1",
  versionCeilings: "[]VersionCeilingV1",
  managedScripts: "[]ManagedScriptV3",
  localHomebrewWrites: "LocalHomebrewWritesV1",
  tapTrust: "[]TapTrustEntryV1",
  versionLockProjection: "VersionLockProjectionV10",
  protocolVersion: "uint64",
  instanceId: "string",
  baselineRevision: "uint64",
  effectiveRevision: "uint64",
  signingKeyEpoch: "uint64",
  issuedAt: "uint64",
  canonicalPayloadSha256: "string",
  canonicalPayloadLength: "uint64",
  signatures: "[]EffectivePolicySignatureV2",
};
/** Render one closed schema object as a Go or Swift record. Name the payload type for an envelope. */
export function wireRecord(name, definition, swift = false, payload = undefined) {
  const fields = Object.keys(definition.properties)
    .map((key) => {
      const type = key === "payload" ? payload : types[key];
      if (!type) throw new Error(`unmapped ${key}`);
      const optional = !definition.required.includes(key);
      if (swift) {
        const native = type
          .replace("EffectivePolicySection", "EffectivePolicyRules")
          .replace("EffectivePolicyBundle", "EffectivePolicyEnvelope")
          .replace("string", "String")
          .replace("uint64", "UInt64")
          .replace(/^\[\](.+)$/, "[$1]");
        return `  public var ${key}: ${native}${optional ? "?" : ""}`;
      }
      const field = (key[0].toUpperCase() + key.slice(1))
        .replace(/Id$/, "ID")
        .replace("Sha256", "SHA256");
      return `${field} ${optional && !type.startsWith("[]") ? "*" : ""}${type} \`json:"${key}${optional ? ",omitempty" : ""}"\``;
    })
    .join("\n");
  return `${swift ? `public struct ${name}: Codable, Sendable` : `type ${name} struct`} {\n${fields}\n}\n`;
}
