import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  installCandidateLicenceEvidenceSchemaIdV1,
  installCandidateLicenceLimitsV1,
  type InstallCandidateLicenceEvidenceV1,
} from "./install-candidate-licence-generated.js";
export * from "./install-candidate-licence-generated.js";

export class InstallCandidateLicenceEvidenceProtocolError extends Error {
  constructor() {
    super("invalid install candidate licence evidence");
  }
}
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const identity =
  /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}\/[a-z0-9][a-z0-9+@._-]{0,127}$/u;
const timestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u;
const encoder = new TextEncoder();
const object = (value: unknown, keys: readonly string[]): value is Record<string, unknown> =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Object.keys(value).length === keys.length &&
  keys.every((key) => Object.hasOwn(value, key));
function packageReference(value: unknown): value is { kind: "formula" | "cask"; identity: string } {
  return (
    object(value, ["kind", "identity"]) &&
    (value.kind === "formula" || value.kind === "cask") &&
    typeof value.identity === "string" &&
    encoder.encode(value.identity).byteLength <=
      installCandidateLicenceLimitsV1.packageIdentityUTF8Bytes &&
    identity.test(value.identity)
  );
}
export function decodeInstallCandidateLicenceEvidenceV1(
  bytes: Uint8Array,
): InstallCandidateLicenceEvidenceV1 {
  let value: Record<string, unknown>;
  try {
    value = decodeStrictProtocolJSONObject(
      bytes,
      installCandidateLicenceLimitsV1.outerIngressBytes,
      installCandidateLicenceLimitsV1.nestingDepth,
      installCandidateLicenceLimitsV1.aggregateJsonNodes,
    );
  } catch {
    throw new InstallCandidateLicenceEvidenceProtocolError();
  }
  if (
    !object(value, [
      "schemaId",
      "protocolVersion",
      "observationId",
      "collectedAt",
      "candidate",
      "closureComplete",
      "packages",
    ]) ||
    value.schemaId !== installCandidateLicenceEvidenceSchemaIdV1 ||
    value.protocolVersion !== 1 ||
    typeof value.observationId !== "string" ||
    !uuid.test(value.observationId) ||
    typeof value.collectedAt !== "string" ||
    !timestamp.test(value.collectedAt) ||
    !Number.isFinite(Date.parse(value.collectedAt)) ||
    !packageReference(value.candidate) ||
    typeof value.closureComplete !== "boolean" ||
    !Array.isArray(value.packages) ||
    value.packages.length === 0 ||
    value.packages.length > installCandidateLicenceLimitsV1.packageEvidenceEntries
  )
    throw new InstallCandidateLicenceEvidenceProtocolError();
  const candidateKey = `${value.candidate.kind}\0${value.candidate.identity}`;
  const seen = new Set<string>();
  let direct = 0;
  for (const entry of value.packages) {
    if (
      !object(entry, ["package", "direct", "closureDepth", "licenceExpression"]) ||
      !packageReference(entry.package) ||
      typeof entry.direct !== "boolean" ||
      typeof entry.closureDepth !== "number" ||
      !Number.isSafeInteger(entry.closureDepth) ||
      entry.closureDepth < 0 ||
      entry.closureDepth > installCandidateLicenceLimitsV1.maximumReportedClosureDepth ||
      !(
        entry.licenceExpression === null ||
        (typeof entry.licenceExpression === "string" &&
          entry.licenceExpression.length > 0 &&
          encoder.encode(entry.licenceExpression).byteLength <=
            installCandidateLicenceLimitsV1.licenceExpressionUTF8Bytes)
      )
    )
      throw new InstallCandidateLicenceEvidenceProtocolError();
    const key = `${entry.package.kind}\0${entry.package.identity}`;
    if (seen.has(key)) throw new InstallCandidateLicenceEvidenceProtocolError();
    seen.add(key);
    if (entry.direct) {
      direct += 1;
      if (entry.closureDepth !== 0 || key !== candidateKey)
        throw new InstallCandidateLicenceEvidenceProtocolError();
    } else if (entry.closureDepth === 0) throw new InstallCandidateLicenceEvidenceProtocolError();
  }
  if (direct !== 1) throw new InstallCandidateLicenceEvidenceProtocolError();
  return value as unknown as InstallCandidateLicenceEvidenceV1;
}
