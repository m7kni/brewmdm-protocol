import { decodeCanonicalBase64urlV1, encodeCanonicalBase64urlV1 } from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  homebrewContainmentReportLimitsV1,
  homebrewContainmentReportSchemaIdV1,
  homebrewContainmentReportSchemaPatternsV1,
} from "./homebrew-containment-report-generated.js";
import {
  homebrewPackageKindsV1,
  homebrewPolicyOperationsV1,
  type HomebrewPackageReferenceV1,
  type HomebrewPolicyOperationV1,
} from "./homebrew-dependency-plan-generated.js";
import { tapOperationLimitsV1 } from "./tap-operation-generated.js";

export {
  homebrewContainmentReportLimitsV1,
  homebrewContainmentReportSchemaIdV1,
  homebrewContainmentReportSchemaPatternsV1,
} from "./homebrew-containment-report-generated.js";
export const homebrewContainmentReportDomainV1 = "brewmdm.homebrew-containment-report" as const;

export const homebrewContainmentOutcomesV1 = Object.freeze([
  "policy-unavailable-or-corrupt",
  "target-denied",
  "prediction-unavailable-or-ambiguous",
  "predicted-member-denied",
  "pre-state-changed",
  "executed-contained",
  "executed-with-admitted-divergence",
  "execution-failed-contained",
  "containment-breach",
  "containment-unknown",
] as const);
export type HomebrewContainmentOutcomeV1 = (typeof homebrewContainmentOutcomesV1)[number];

export const homebrewContainmentChangeKindsV1 = Object.freeze([
  "added",
  "changed",
  "removed",
] as const);
export type HomebrewContainmentChangeKindV1 = (typeof homebrewContainmentChangeKindsV1)[number];

export const homebrewContainmentAdmissionsV1 = Object.freeze(["admitted", "denied"] as const);
export type HomebrewContainmentAdmissionV1 = (typeof homebrewContainmentAdmissionsV1)[number];

export interface HomebrewContainmentChangeV1 {
  readonly reference: HomebrewPackageReferenceV1;
  readonly change: HomebrewContainmentChangeKindV1;
  readonly admission: HomebrewContainmentAdmissionV1;
}

export interface HomebrewContainmentReportV1 {
  readonly schemaId: typeof homebrewContainmentReportSchemaIdV1;
  readonly protocolVersion: typeof homebrewContainmentReportLimitsV1.protocolVersion;
  readonly executionId: string;
  readonly operation: HomebrewPolicyOperationV1 | "tap-add";
  readonly target: HomebrewPackageReferenceV1 | { readonly kind: "tap"; readonly identity: string };
  readonly effectiveRevision: number;
  readonly authenticatedEnvelopeDigest: string;
  readonly planDigest: string;
  readonly preStateDigest: string;
  readonly postStateDigest: string | null;
  readonly outcome: HomebrewContainmentOutcomeV1;
  readonly unexpectedChanges: readonly HomebrewContainmentChangeV1[];
}

export class HomebrewContainmentReportProtocolError extends Error {
  constructor() {
    super("invalid-homebrew-containment-report");
    this.name = "HomebrewContainmentReportProtocolError";
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const identityPattern = new RegExp(homebrewContainmentReportSchemaPatternsV1.packageIdentity);
const uuidPattern = new RegExp(homebrewContainmentReportSchemaPatternsV1.uuid);

function invalid(): never {
  throw new HomebrewContainmentReportProtocolError();
}

export function canonicalizeHomebrewContainmentChangesV1(
  changes: readonly HomebrewContainmentChangeV1[],
): readonly HomebrewContainmentChangeV1[] {
  const canonical = changes
    .map((change) => ({
      ...change,
      reference: { ...change.reference },
    }))
    .sort(compareChanges);
  for (let index = 0; index < canonical.length; index += 1) {
    const change = canonical[index];
    if (
      change === undefined ||
      !validChange(change) ||
      (index > 0 && compareChanges(canonical[index - 1]!, change) === 0)
    ) {
      invalid();
    }
  }
  return canonical;
}

export function buildHomebrewContainmentReportBytesV1(
  report: HomebrewContainmentReportV1,
): Uint8Array {
  validateReport(report);
  return frame([
    encoder.encode(homebrewContainmentReportDomainV1),
    Uint8Array.of(homebrewContainmentReportLimitsV1.protocolVersion),
    decodeUUID(report.executionId),
    encoder.encode(report.operation),
    encoder.encode(report.target.kind),
    encoder.encode(report.target.identity),
    uint64(report.effectiveRevision),
    decodeDigest(report.authenticatedEnvelopeDigest),
    decodeDigest(report.planDigest),
    decodeDigest(report.preStateDigest),
    report.postStateDigest === null ? new Uint8Array() : decodeDigest(report.postStateDigest),
    encoder.encode(report.outcome),
    ...report.unexpectedChanges.flatMap((change) => [
      encoder.encode(change.reference.kind),
      encoder.encode(change.reference.identity),
      encoder.encode(change.change),
      encoder.encode(change.admission),
    ]),
  ]);
}

export async function hashHomebrewContainmentReportV1(
  report: HomebrewContainmentReportV1,
): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.digest(
      "SHA-256",
      Uint8Array.from(buildHomebrewContainmentReportBytesV1(report)),
    ),
  );
}

export async function verifyHomebrewContainmentReportV1(
  report: HomebrewContainmentReportV1,
  digest: string,
): Promise<boolean> {
  try {
    const expected = decodeDigest(digest);
    const actual = await hashHomebrewContainmentReportV1(report);
    return (
      expected.length === actual.length && expected.every((byte, index) => byte === actual[index])
    );
  } catch {
    return false;
  }
}

export function decodeHomebrewContainmentReportV1(bytes: Uint8Array): HomebrewContainmentReportV1 {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      homebrewContainmentReportLimitsV1.ingressBytes,
      homebrewContainmentReportLimitsV1.nestingDepth,
      homebrewContainmentReportLimitsV1.aggregateJsonNodes,
    );
    if (!exactKeys(value, reportKeys)) invalid();
    const report: HomebrewContainmentReportV1 = {
      schemaId: text(value, "schemaId") as typeof homebrewContainmentReportSchemaIdV1,
      protocolVersion: number(
        value,
        "protocolVersion",
      ) as typeof homebrewContainmentReportLimitsV1.protocolVersion,
      executionId: text(value, "executionId"),
      operation: text(value, "operation") as HomebrewPolicyOperationV1 | "tap-add",
      target: containmentTarget(value.target),
      effectiveRevision: number(value, "effectiveRevision"),
      authenticatedEnvelopeDigest: text(value, "authenticatedEnvelopeDigest"),
      planDigest: text(value, "planDigest"),
      preStateDigest: text(value, "preStateDigest"),
      postStateDigest: nullableText(value, "postStateDigest"),
      outcome: text(value, "outcome") as HomebrewContainmentOutcomeV1,
      unexpectedChanges: changes(value.unexpectedChanges),
    };
    validateReport(report);
    return report;
  } catch {
    return invalid();
  }
}

const reportKeys = [
  "schemaId",
  "protocolVersion",
  "executionId",
  "operation",
  "target",
  "effectiveRevision",
  "authenticatedEnvelopeDigest",
  "planDigest",
  "preStateDigest",
  "postStateDigest",
  "outcome",
  "unexpectedChanges",
] as const;

function changes(value: unknown): readonly HomebrewContainmentChangeV1[] {
  if (!Array.isArray(value) || value.length > homebrewContainmentReportLimitsV1.unexpectedChanges)
    invalid();
  return value.map((candidate) => {
    if (!record(candidate) || !exactKeys(candidate, ["reference", "change", "admission"]))
      invalid();
    return {
      reference: reference(candidate.reference),
      change: text(candidate, "change") as HomebrewContainmentChangeKindV1,
      admission: text(candidate, "admission") as HomebrewContainmentAdmissionV1,
    };
  });
}

function reference(value: unknown): HomebrewPackageReferenceV1 {
  if (!record(value) || !exactKeys(value, ["kind", "identity"])) invalid();
  return {
    kind: text(value, "kind") as HomebrewPackageReferenceV1["kind"],
    identity: text(value, "identity"),
  };
}

function validateReport(report: HomebrewContainmentReportV1): void {
  if (
    report.schemaId !== homebrewContainmentReportSchemaIdV1 ||
    report.protocolVersion !== homebrewContainmentReportLimitsV1.protocolVersion ||
    !validContainmentOperationTarget(report.operation, report.target) ||
    !validEffectiveRevision(report.effectiveRevision) ||
    !homebrewContainmentOutcomesV1.includes(report.outcome) ||
    report.unexpectedChanges.length > homebrewContainmentReportLimitsV1.unexpectedChanges
  ) {
    invalid();
  }
  decodeUUID(report.executionId);
  decodeDigest(report.authenticatedEnvelopeDigest);
  decodeDigest(report.planDigest);
  decodeDigest(report.preStateDigest);
  if (report.postStateDigest !== null) decodeDigest(report.postStateDigest);
  for (let index = 0; index < report.unexpectedChanges.length; index += 1) {
    const change = report.unexpectedChanges[index];
    if (
      change === undefined ||
      !validChange(change) ||
      (index > 0 && compareChanges(report.unexpectedChanges[index - 1]!, change) >= 0)
    ) {
      invalid();
    }
  }
  const containsDenied = report.unexpectedChanges.some((change) => change.admission === "denied");
  if (
    (containsDenied && report.outcome !== "containment-breach") ||
    (report.outcome === "containment-breach" && !containsDenied) ||
    (report.outcome === "containment-unknown" && report.postStateDigest !== null) ||
    ((["executed-contained", "executed-with-admitted-divergence"] as const).includes(
      report.outcome as "executed-contained" | "executed-with-admitted-divergence",
    ) &&
      containsDenied)
  ) {
    invalid();
  }
}

function containmentTarget(
  value: unknown,
): HomebrewPackageReferenceV1 | { readonly kind: "tap"; readonly identity: string } {
  if (!record(value) || !exactKeys(value, ["kind", "identity"])) invalid();
  return {
    kind: text(value, "kind") as HomebrewPackageReferenceV1["kind"] | "tap",
    identity: text(value, "identity"),
  };
}

function validContainmentOperationTarget(
  operation: HomebrewPolicyOperationV1 | "tap-add",
  target: HomebrewPackageReferenceV1 | { readonly kind: "tap"; readonly identity: string },
): boolean {
  if (operation === "tap-add") {
    return (
      target.kind === "tap" &&
      new TextEncoder().encode(target.identity).byteLength <=
        tapOperationLimitsV1.tapNameUTF8Bytes &&
      /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}$/u.test(target.identity)
    );
  }
  return (
    homebrewPolicyOperationsV1.includes(operation) &&
    target.kind !== "tap" &&
    validReference(target)
  );
}

function validChange(change: HomebrewContainmentChangeV1): boolean {
  return (
    validReference(change.reference) &&
    homebrewContainmentChangeKindsV1.includes(change.change) &&
    homebrewContainmentAdmissionsV1.includes(change.admission)
  );
}

function validReference(reference: HomebrewPackageReferenceV1): boolean {
  return homebrewPackageKindsV1.includes(reference.kind) && validIdentity(reference.identity);
}

function validIdentity(value: string): boolean {
  return (
    encoder.encode(value).length <= homebrewContainmentReportLimitsV1.packageIdentityUtf8Bytes &&
    identityPattern.test(value)
  );
}

function validEffectiveRevision(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= homebrewContainmentReportLimitsV1.minimumEffectiveRevision &&
    value <= homebrewContainmentReportLimitsV1.maximumSafeInteger
  );
}

function compareReferences(
  left: HomebrewPackageReferenceV1,
  right: HomebrewPackageReferenceV1,
): number {
  if (left.kind < right.kind) return -1;
  if (left.kind > right.kind) return 1;
  if (left.identity < right.identity) return -1;
  if (left.identity > right.identity) return 1;
  return 0;
}

function compareChanges(
  left: HomebrewContainmentChangeV1,
  right: HomebrewContainmentChangeV1,
): number {
  return compareReferences(left.reference, right.reference);
}

function decodeUUID(value: string): Uint8Array {
  if (!uuidPattern.test(value)) invalid();
  const bytes = Buffer.from(value.replaceAll("-", ""), "hex");
  if (bytes.length !== homebrewContainmentReportLimitsV1.uuidBytes) invalid();
  return bytes;
}

function decodeDigest(value: string): Uint8Array {
  try {
    return decodeCanonicalBase64urlV1(value, homebrewContainmentReportLimitsV1.digestBytes);
  } catch {
    return invalid();
  }
}

function uint64(value: number): Uint8Array {
  const output = new Uint8Array(homebrewContainmentReportLimitsV1.unsignedIntegerFrameBytes);
  let remaining = BigInt(value);
  for (let index = output.length - 1; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  if (remaining !== 0n) invalid();
  return output;
}

function frame(values: readonly Uint8Array[]): Uint8Array {
  const width = homebrewContainmentReportLimitsV1.frameLengthBytes;
  const maximum = 2 ** (width * 8) - 1;
  const output = new Uint8Array(values.reduce((total, value) => total + width + value.length, 0));
  let offset = 0;
  for (const value of values) {
    if (value.length > maximum) invalid();
    let length = value.length;
    for (let index = width - 1; index >= 0; index -= 1) {
      output[offset + index] = length & 0xff;
      length >>>= 8;
    }
    output.set(value, offset + width);
    offset += width + value.length;
  }
  return output;
}

function text(value: Record<string, unknown>, key: string): string {
  const result = value[key];
  if (typeof result !== "string") invalid();
  return result;
}

function nullableText(value: Record<string, unknown>, key: string): string | null {
  const result = value[key];
  if (result !== null && typeof result !== "string") invalid();
  return result;
}

function number(value: Record<string, unknown>, key: string): number {
  const result = value[key];
  if (typeof result !== "number") invalid();
  return result;
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  return (
    actual.length === expected.length &&
    expected
      .slice()
      .sort()
      .every((key, index) => key === actual[index])
  );
}

export function encodeHomebrewContainmentReportDigestV1(value: Uint8Array): string {
  if (value.length !== homebrewContainmentReportLimitsV1.digestBytes) invalid();
  return encodeCanonicalBase64urlV1(value);
}
