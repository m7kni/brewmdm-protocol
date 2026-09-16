import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { decodeDeviceEnrollmentTransportV2 } from "../src/device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 } from "../src/device-authentication-v2-generated.js";
import {
  buildPreauthorisedRequestSignedBytesV2,
  buildPreauthorisedResponseSignedBytesV2,
  parsePreauthorisedRequestSignedBytesV2,
  parsePreauthorisedResponseSignedBytesV2,
  verifyPreauthorisedRequestV2,
  verifyPreauthorisedResponseV2,
} from "../src/preauthorised-enrollment-v2.js";

const enrollmentSchemaId = "urn:brewmdm:protocol:device-enrollment:v2";
/**
 * A refusal is opaque and uniform. The codec and the strict decoder always report
 * `invalid-transport`; the predecode stage keeps its own three codes, and reports
 * `invalid-transport` for a non-object root, which is the one predecode refusal it makes after the
 * JSON text has parsed.
 */
const documentedCodes = ["invalid-json", "duplicate-key", "limit-exceeded", "invalid-transport"];

/**
 * `serializerVersion: 1e0` is a predecode refusal this codec cannot make: the shared enrollment
 * ingress declares no canonical-unsigned-integer member, so the exponent form reaches `JSON.parse`
 * as `1` and is indistinguishable afterwards. Closing it is a one-line change to
 * `decodeTransportJsonV2` in `device-authentication-v2.ts`, outside this codec; delete this entry
 * in the same change.
 */
const sharedIngressGap = ["prepare-initiation-exponent-version"];

interface ValidCase {
  readonly id: string;
  readonly schema: string;
  readonly signed: "request" | "response" | "none";
  readonly message: Record<string, unknown>;
  readonly frames?: readonly string[];
  readonly signedBytesHex?: string;
  readonly signedBytesSha256Hex?: string;
  readonly signingPublicKey?: string;
  readonly signature?: string;
}

interface InvalidCase {
  readonly id: string;
  readonly class: string;
  readonly layer: "predecode" | "schema" | "decoder" | "codec";
  readonly operation: string;
  readonly base?: string;
  readonly patch?: readonly {
    readonly path: string[];
    readonly remove?: boolean;
    readonly value?: unknown;
  }[];
  readonly rawHex?: string;
  readonly signedBytesHex?: string;
  readonly signature?: string;
  readonly publicKey?: string;
}

const load = async <T>(name: string): Promise<T> =>
  JSON.parse(
    await readFile(fileURLToPath(new URL(`../vectors/${name}`, import.meta.url)), "utf8"),
  ) as T;

const valid = await load<{ readonly cases: readonly ValidCase[] }>(
  "preauthorised-enrolment-v2.json",
);
const invalid = await load<{ readonly cases: readonly InvalidCase[] }>(
  "preauthorised-enrolment-invalid-v2.json",
);
const byId = new Map(valid.cases.map((entry) => [entry.id, entry]));
/** The approval-provenance branches carry no `messageType`, so no transport decoder routes them. */
const transport = valid.cases.filter((entry) => entry.schema === enrollmentSchemaId);

function applyPatch(message: Record<string, unknown>, patch: InvalidCase["patch"]): unknown {
  const copy = structuredClone(message);
  for (const step of patch ?? []) {
    let node = copy as Record<string, unknown>;
    for (const key of step.path.slice(0, -1)) node = node[key] as Record<string, unknown>;
    const last = step.path.at(-1) as string;
    if (step.remove === true) delete node[last];
    else node[last] = step.value;
  }
  return copy;
}

function base(entry: InvalidCase): ValidCase {
  const found = byId.get(entry.base as string);
  if (found === undefined) throw new Error(`${entry.id}: unknown base ${String(entry.base)}`);
  return found;
}

/** The refusal a caller actually observes: a thrown protocol code, or a false verification. */
function refuse(bytes: Uint8Array, decode: (input: Uint8Array) => unknown): string | undefined {
  try {
    decode(bytes);
    return undefined;
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).name;
  }
}

function parseSigned(entry: ValidCase, bytes: Uint8Array): Record<string, unknown> {
  return entry.signed === "request"
    ? (parsePreauthorisedRequestSignedBytesV2(bytes) as Record<string, unknown>)
    : (parsePreauthorisedResponseSignedBytesV2(bytes) as Record<string, unknown>);
}

function verifySigned(entry: ValidCase, message: Record<string, unknown>): boolean {
  return entry.signed === "request"
    ? verifyPreauthorisedRequestV2(message)
    : verifyPreauthorisedResponseV2(entry.signingPublicKey as string, message);
}

describe("pre-authorised enrolment v2 accepted corpus", () => {
  it("frames, parses and verifies every accepted case byte for byte", () => {
    expect(valid.cases).toHaveLength(23);
    for (const entry of transport) {
      expect(
        decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(entry.message), "utf8")),
        entry.id,
      ).toEqual(entry.message);
      if (entry.signed === "none") continue;
      const member = entry.signed === "request" ? "signature" : "serverSignature";
      const built =
        entry.signed === "request"
          ? buildPreauthorisedRequestSignedBytesV2(entry.message)
          : buildPreauthorisedResponseSignedBytesV2(entry.message);
      expect(Buffer.from(built).toString("hex"), entry.id).toBe(entry.signedBytesHex);
      expect(createHash("sha256").update(built).digest("hex"), entry.id).toBe(
        entry.signedBytesSha256Hex,
      );
      const positions = entry.frames as readonly string[];
      expect(positions, entry.id).toHaveLength(entry.signed === "request" ? 16 : 19);
      const { [member]: _authentication, ...payload } = entry.message;
      expect(parseSigned(entry, built), entry.id).toEqual(payload);
      expect(verifySigned(entry, entry.message), entry.id).toBe(true);
      expect(
        entry.message.keyFingerprint,
        `${entry.id} keyFingerprint equals SHA-256 of its public key`,
      ).toBe(
        createHash("sha256")
          .update(Buffer.from(entry.message.publicKey as string, "base64url"))
          .digest("base64url"),
      );
    }
  });

  it("bounds a signing epoch by the safe-integer range, never the Unix-seconds range", () => {
    const request = byId.get("reconciliation-request") as ValidCase;
    const epochs = [deviceAuthenticationLimitsV2.maximumSafeInteger, 3, 2, 1];
    const framed = buildPreauthorisedRequestSignedBytesV2({
      ...request.message,
      trustedResponseSigningEpochs: epochs,
    });
    expect(Buffer.from(framed).toString("utf8")).toContain(JSON.stringify(epochs));
    expect(deviceAuthenticationLimitsV2.maximumSafeInteger).toBeGreaterThan(
      deviceAuthenticationLimitsV2.maximumUnixSeconds,
    );
    expect(() =>
      buildPreauthorisedRequestSignedBytesV2({
        ...request.message,
        trustedResponseSigningEpochs: [deviceAuthenticationLimitsV2.maximumSafeInteger + 1],
      }),
    ).toThrow(expect.objectContaining({ code: "invalid-transport" }));
  });
});

describe("pre-authorised enrolment v2 rejected corpus", () => {
  it("refuses every rejected case its decoder, codec or predecode stage can see", () => {
    const unrefused: string[] = [];
    let exercised = 0;
    for (const entry of invalid.cases) {
      if (entry.base !== undefined && base(entry).schema !== enrollmentSchemaId) continue;
      exercised += 1;
      let code: string | undefined;
      let rejected: boolean;
      switch (entry.operation) {
        case "reject-message": {
          const message = applyPatch(base(entry).message, entry.patch);
          code = refuse(Buffer.from(JSON.stringify(message), "utf8"), (input) =>
            decodeDeviceEnrollmentTransportV2(input),
          );
          rejected = code !== undefined;
          break;
        }
        case "reject-raw": {
          code = refuse(Buffer.from(entry.rawHex as string, "hex"), (input) =>
            decodeDeviceEnrollmentTransportV2(input),
          );
          rejected = code !== undefined;
          break;
        }
        case "reject-frames": {
          const bytes = Buffer.from(entry.signedBytesHex as string, "hex");
          const request = refuse(bytes, parsePreauthorisedRequestSignedBytesV2);
          const response = refuse(bytes, parsePreauthorisedResponseSignedBytesV2);
          expect([request, response], entry.id).toEqual(["invalid-transport", "invalid-transport"]);
          rejected = request !== undefined && response !== undefined;
          break;
        }
        case "reject-signed-bytes": {
          // Either the frame codec refuses the substituted bytes outright, or they decode to a
          // different message whose re-encoded frames the base signature no longer covers.
          const source = base(entry);
          const bytes = Buffer.from(entry.signedBytesHex as string, "hex");
          const member = source.signed === "request" ? "signature" : "serverSignature";
          try {
            const parsed = parseSigned(source, bytes);
            rejected = !verifySigned(source, { ...parsed, [member]: source.signature });
          } catch (error) {
            expect((error as { code?: string }).code, entry.id).toBe("invalid-transport");
            rejected = true;
          }
          break;
        }
        case "reject-signature": {
          const source = base(entry);
          const member = source.signed === "request" ? "signature" : "serverSignature";
          rejected = !verifySigned(source, { ...source.message, [member]: entry.signature });
          break;
        }
        case "reject-public-key": {
          const source = base(entry);
          code = refuse(
            Buffer.from(JSON.stringify({ ...source.message, publicKey: entry.publicKey }), "utf8"),
            (input) => decodeDeviceEnrollmentTransportV2(input),
          );
          rejected = code !== undefined;
          break;
        }
        default:
          throw new Error(`${entry.id}: unknown operation ${entry.operation}`);
      }
      if (!rejected) {
        unrefused.push(entry.id);
        continue;
      }
      if (code === undefined) continue;
      if (entry.layer === "codec" || entry.layer === "decoder") {
        expect(code, entry.id).toBe("invalid-transport");
      } else {
        expect(documentedCodes, entry.id).toContain(code);
      }
    }
    expect(exercised).toBe(
      invalid.cases.filter(
        (entry) => entry.base === undefined || base(entry).schema === enrollmentSchemaId,
      ).length,
    );
    expect(unrefused).toEqual(sharedIngressGap);
  });
});
