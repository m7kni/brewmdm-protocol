import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  type HomebrewMirrorArtefactAdmissionV1,
  type HomebrewMirrorArtefactOfferRequestV1,
  homebrewMirrorArtefactAdmissionFieldsV1,
  homebrewMirrorArtefactAdmissionLimitsV1,
  homebrewMirrorArtefactAdmissionPatternsV1,
  homebrewMirrorArtefactAdmissionSchemaIdsV1,
  homebrewMirrorArtefactOfferRequestFieldsV1,
} from "./homebrew-mirror-artefact-admission-generated.js";
import { isCanonicalHomebrewMirrorURLV1 } from "./homebrew-mirror-configuration.js";

export * from "./homebrew-mirror-artefact-admission-generated.js";

export class HomebrewMirrorArtefactAdmissionProtocolError extends Error {
  constructor(readonly code: "invalid-transport" | "invalid-envelope") {
    super(code);
    this.name = "HomebrewMirrorArtefactAdmissionProtocolError";
  }
}

const encoder = new TextEncoder();
const limits = homebrewMirrorArtefactAdmissionLimitsV1;
const uuidPattern = new RegExp(homebrewMirrorArtefactAdmissionPatternsV1.uuid, "u");
const digestPattern = new RegExp(homebrewMirrorArtefactAdmissionPatternsV1.sha256Base64URL, "u");
const formulaNamePattern = new RegExp(homebrewMirrorArtefactAdmissionPatternsV1.formulaName, "u");
const bottleTagPattern = new RegExp(homebrewMirrorArtefactAdmissionPatternsV1.bottleTag, "u");
const artefactPattern = new RegExp(homebrewMirrorArtefactAdmissionPatternsV1.artefactSha256, "u");

function fail(code: HomebrewMirrorArtefactAdmissionProtocolError["code"]): never {
  throw new HomebrewMirrorArtefactAdmissionProtocolError(code);
}

function exact(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function bounded(value: unknown, maximumBytes: number): value is string {
  return typeof value === "string" && encoder.encode(value).byteLength <= maximumBytes;
}

function uuid(value: unknown): boolean {
  return bounded(value, limits.uuidUTF8Bytes) && uuidPattern.test(value);
}

function digest(value: unknown): boolean {
  if (!bounded(value, limits.sha256Base64URLUTF8Bytes) || !digestPattern.test(value)) return false;
  const decoded = Buffer.from(value, "base64url");
  return decoded.byteLength === 32 && decoded.toString("base64url") === value;
}

/** A fully qualified formula identity within the limits file's bound. */
export function validHomebrewMirrorArtefactFormulaNameV1(value: unknown): value is string {
  return bounded(value, limits.formulaNameUTF8Bytes) && formulaNamePattern.test(value);
}

/** A Homebrew bottle tag within the limits file's bound. */
export function validHomebrewMirrorArtefactBottleTagV1(value: unknown): value is string {
  return bounded(value, limits.bottleTagUTF8Bytes) && bottleTagPattern.test(value);
}

/** A canonical Cut 1 mirror URL that names an object (at least one path segment). */
export function validHomebrewMirrorArtefactURLV1(value: unknown): value is string {
  return (
    bounded(value, limits.mirrorURLUTF8Bytes) &&
    isCanonicalHomebrewMirrorURLV1(value) &&
    value.slice("https://".length).includes("/")
  );
}

function validOfferRequest(value: unknown): value is HomebrewMirrorArtefactOfferRequestV1 {
  if (!exact(value, homebrewMirrorArtefactOfferRequestFieldsV1)) return false;
  return (
    value.schemaId === homebrewMirrorArtefactAdmissionSchemaIdsV1.offerRequest &&
    value.protocolVersion === limits.protocolVersion &&
    uuid(value.operationId) &&
    uuid(value.deliveryAttemptId) &&
    digest(value.offerDigest) &&
    validHomebrewMirrorArtefactBottleTagV1(value.bottleTag)
  );
}

function validAdmission(value: unknown): value is HomebrewMirrorArtefactAdmissionV1 {
  if (!exact(value, homebrewMirrorArtefactAdmissionFieldsV1)) return false;
  return (
    value.schemaId === homebrewMirrorArtefactAdmissionSchemaIdsV1.admission &&
    value.protocolVersion === limits.protocolVersion &&
    uuid(value.operationId) &&
    uuid(value.deliveryAttemptId) &&
    digest(value.offerDigest) &&
    uuid(value.materialisationJobId) &&
    digest(value.materialisationJobDigest) &&
    uuid(value.assignmentId) &&
    typeof value.assignmentRevision === "number" &&
    Number.isSafeInteger(value.assignmentRevision) &&
    value.assignmentRevision >= 1 &&
    value.assignmentRevision <= limits.maximumSafeInteger &&
    digest(value.assignmentDigest) &&
    uuid(value.materialisationPlanId) &&
    digest(value.materialisationPlanDigest) &&
    validHomebrewMirrorArtefactFormulaNameV1(value.formulaName) &&
    validHomebrewMirrorArtefactBottleTagV1(value.bottleTag) &&
    bounded(value.artefactSha256, limits.artefactSHA256HexUTF8Bytes) &&
    artefactPattern.test(value.artefactSha256) &&
    validHomebrewMirrorArtefactURLV1(value.mirrorUrl)
  );
}

export function validHomebrewMirrorArtefactOfferRequestV1(
  value: unknown,
): value is HomebrewMirrorArtefactOfferRequestV1 {
  return validOfferRequest(value);
}

export function validHomebrewMirrorArtefactAdmissionV1(
  value: unknown,
): value is HomebrewMirrorArtefactAdmissionV1 {
  return validAdmission(value);
}

function parse(
  bytes: Uint8Array,
  nodes: number,
  integers: readonly string[],
): Record<string, unknown> {
  try {
    return decodeStrictProtocolJSONObject(
      bytes,
      limits.ingressBytes,
      limits.nestingDepth,
      nodes,
      new Set(integers),
    );
  } catch {
    fail("invalid-transport");
  }
}

export function decodeHomebrewMirrorArtefactOfferRequestV1(
  bytes: Uint8Array,
): HomebrewMirrorArtefactOfferRequestV1 {
  const value = parse(bytes, limits.offerRequestAggregateJsonNodes, ["protocolVersion"]);
  if (!validOfferRequest(value)) fail("invalid-envelope");
  return value;
}

export function decodeHomebrewMirrorArtefactAdmissionV1(
  bytes: Uint8Array,
): HomebrewMirrorArtefactAdmissionV1 {
  const value = parse(bytes, limits.admissionAggregateJsonNodes, [
    "protocolVersion",
    "assignmentRevision",
  ]);
  if (!validAdmission(value)) fail("invalid-envelope");
  return value;
}

function encodeFields(value: Record<string, unknown>, fields: readonly string[]): Uint8Array {
  const bytes = encoder.encode(
    JSON.stringify(Object.fromEntries(fields.map((field) => [field, value[field]]))),
  );
  if (bytes.byteLength > limits.ingressBytes) fail("invalid-transport");
  return bytes;
}

export function encodeHomebrewMirrorArtefactOfferRequestV1(
  value: HomebrewMirrorArtefactOfferRequestV1,
): Uint8Array {
  if (!validOfferRequest(value)) fail("invalid-envelope");
  return encodeFields(
    value as unknown as Record<string, unknown>,
    homebrewMirrorArtefactOfferRequestFieldsV1,
  );
}

export function encodeHomebrewMirrorArtefactAdmissionV1(
  value: HomebrewMirrorArtefactAdmissionV1,
): Uint8Array {
  if (!validAdmission(value)) fail("invalid-envelope");
  return encodeFields(
    value as unknown as Record<string, unknown>,
    homebrewMirrorArtefactAdmissionFieldsV1,
  );
}

/** Whether admission answers request: same operation, attempt, offer and bottle tag. */
export function homebrewMirrorArtefactAdmissionAnswersV1(
  request: HomebrewMirrorArtefactOfferRequestV1,
  admission: HomebrewMirrorArtefactAdmissionV1,
): boolean {
  return (
    validOfferRequest(request) &&
    validAdmission(admission) &&
    request.operationId === admission.operationId &&
    request.deliveryAttemptId === admission.deliveryAttemptId &&
    request.offerDigest === admission.offerDigest &&
    request.bottleTag === admission.bottleTag
  );
}
