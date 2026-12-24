import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  authenticateEffectivePolicyV12,
  authenticateStandingPolicyV12,
  buildEffectivePolicySignedBytesV12,
  canonicalizeEffectivePolicyPayloadV12,
  decodeCanonicalEffectivePolicyPayloadV12,
  decodeEffectivePolicyTransportV12,
  decodeReaderCapabilityCandidateV10,
  decodeReaderCapabilityCandidateV11,
  type EffectivePolicyBundleV12,
  encodeEffectivePolicyTransportV12,
  encodeReaderCapabilityCandidateV10,
  encodeReaderCapabilityCandidateV11,
  readerCapabilityCandidateBodyDigestV10,
  readerCapabilityCandidateBodyDigestV11,
  readerCapabilitySetDigestV10,
  readerCapabilitySetDigestV11,
  verifyTapTrustApplicationReportBindingV12,
  authenticateEffectivePolicyV11,
  buildEffectivePolicySignedBytesV11,
  canonicalizeEffectivePolicyPayloadV11,
  decodeCanonicalEffectivePolicyPayloadV11,
  decodeEffectivePolicyTransportV11,
  decodeReaderCapabilityCandidateV9,
  type EffectivePolicyBundleV11,
  encodeEffectivePolicyTransportV11,
  managedScriptMaximumLifetimeSecondsV3,
  managedScriptLimitsV1,
  readerCapabilityCandidateBodyDigestV9,
  readerCapabilitySetDigestV9,
  managedScriptMaximumConcurrentStartsV3,
  buildEffectivePolicySignedBytesV10,
  buildEffectivePolicySignedBytesV8,
  canonicalizeEffectivePolicyPayloadV10,
  canonicalizeEffectivePolicyPayloadV8,
  decodeEffectivePolicyTransportV10,
  decodeEffectivePolicyTransportV8,
  decodeEffectivePolicyTransportV9,
  decodeReaderCapabilityCandidateV6,
  decodeReaderCapabilityCandidateV7,
  decodeReaderCapabilityCandidateV8,
  decodeTapTrustApplicationReportV1,
  decodeTapTrustApplicationReportV2,
  deriveTapTrustRepairRowsV2,
  type EffectivePolicyBundleV10,
  type EffectivePolicyBundleV8,
  effectivePolicyProtocolVersionV10,
  effectivePolicySchemaIdV10,
  encodeEffectivePolicyTransportV10,
  encodeEffectivePolicyTransportV8,
  encodeReaderCapabilityCandidateV7,
  encodeReaderCapabilityCandidateV8,
  encodeTapTrustApplicationReportV2,
  readerCapabilityCandidateBodyDigestV6,
  readerCapabilityCandidateBodyDigestV7,
  readerCapabilityCandidateBodyDigestV8,
  readerCapabilitySetDigestV6,
  readerCapabilitySetDigestV7,
  readerCapabilitySetDigestV8,
  type TapTrustApplicationReportV2,
  type TapTrustBindingContextV2,
  validatePrivateTapReaderSetV2,
  validateManagedScriptsV3,
  verifyEffectivePolicyIdentityV10,
  verifyEffectivePolicyIdentityV8,
  verifyTapTrustApplicationReportBindingV2,
} from "../src/index.js";

function read<T>(path: string): T {
  return JSON.parse(readFileSync(new URL(`../../${path}`, import.meta.url), "utf8")) as T;
}

type CandidateVector = {
  cases: {
    id: string;
    rawJson: string;
    result: string;
    bodyDigest?: string;
    setDigest?: string;
  }[];
};
const v7 = read<CandidateVector>("vectors/reader-capability-candidate-v7.json");
const v8 = read<CandidateVector>("vectors/reader-capability-candidate-v8.json");
function first<T>(items: readonly T[]): T {
  const item = items[0];
  if (item === undefined) throw new Error("empty fixture");
  return item;
}
const tCaps: readonly string[] = JSON.parse(first(v7.cases).rawJson).readerCapabilities;
const pCaps: readonly string[] = JSON.parse(first(v8.cases).rawJson).readerCapabilities;

it("applies the shared v7 and v8 candidate cases without a legacy fallback", () => {
  for (const c of v7.cases) {
    const raw = Buffer.from(c.rawJson);
    if (c.result === "reject-codec" || c.result === "reject-schema") {
      expect(() => readerCapabilityCandidateBodyDigestV7(raw), c.id).toThrow();
      continue;
    }
    const candidate = decodeReaderCapabilityCandidateV7(raw);
    expect(decodeReaderCapabilityCandidateV7(encodeReaderCapabilityCandidateV7(candidate))).toEqual(
      candidate,
    );
    expect(() => decodeReaderCapabilityCandidateV8(raw)).toThrow();
    expect(() => decodeReaderCapabilityCandidateV6(raw)).toThrow();
    if (c.result === "reject-session") {
      expect(() => validatePrivateTapReaderSetV2(candidate.readerCapabilities)).toThrow();
      continue;
    }
    expect(() => validatePrivateTapReaderSetV2(candidate.readerCapabilities)).not.toThrow();
    expect(readerCapabilityCandidateBodyDigestV7(raw), c.id).toBe(c.bodyDigest);
    expect(readerCapabilitySetDigestV7(candidate.readerCapabilities), c.id).toBe(c.setDigest);
  }
  for (const c of v8.cases) {
    const raw = Buffer.from(c.rawJson);
    if (c.result !== "accept") {
      expect(() => readerCapabilityCandidateBodyDigestV8(raw), c.id).toThrow();
      continue;
    }
    const candidate = decodeReaderCapabilityCandidateV8(raw);
    expect(decodeReaderCapabilityCandidateV8(encodeReaderCapabilityCandidateV8(candidate))).toEqual(
      candidate,
    );
    expect(readerCapabilityCandidateBodyDigestV8(raw), c.id).toBe(c.bodyDigest);
    expect(readerCapabilitySetDigestV8(candidate.readerCapabilities), c.id).toBe(c.setDigest);
    expect(() => decodeReaderCapabilityCandidateV7(raw)).toThrow();
    expect(() => decodeReaderCapabilityCandidateV6(raw)).toThrow();
  }
  const legacy = read<{
    candidateRaw: string;
    candidateBodyDigest: string;
    capabilitySetDigest: string;
  }>("vectors/forwarded-local-homebrew-writes-v1.json");
  const raw = Buffer.from(legacy.candidateRaw);
  expect(readerCapabilityCandidateBodyDigestV6(raw)).toBe(legacy.candidateBodyDigest);
  expect(
    readerCapabilitySetDigestV6(decodeReaderCapabilityCandidateV6(raw).readerCapabilities),
  ).toBe(legacy.capabilitySetDigest);
  expect(() => decodeReaderCapabilityCandidateV7(raw)).toThrow();
  expect(() => decodeReaderCapabilityCandidateV8(raw)).toThrow();
});

it("rejects ambiguous and over-budget candidate bytes at original ingress", () => {
  const { authenticationIngressBytes } = read<{ authenticationIngressBytes: number }>(
    "schema/device-authentication-limits.v2.json",
  );
  for (const [vector, decode] of [
    [v7, decodeReaderCapabilityCandidateV7],
    [v8, decodeReaderCapabilityCandidateV8],
  ] as const) {
    const { rawJson } = first(vector.cases);
    const limit = rawJson.padEnd(authenticationIngressBytes, " ");
    expect(() => decode(Buffer.from(limit))).not.toThrow();
    expect(() => decode(Buffer.from(`${limit} `))).toThrow();
    for (const invalid of [
      Buffer.from(rawJson.replace('"keyId"', '"k\\u0065yId"')),
      Buffer.from(`{"keyId":null,${rawJson.slice(1)}`),
      Buffer.from(`${rawJson} {}`),
      Buffer.concat([Buffer.from(rawJson.slice(0, -1)), Buffer.from([0xff, 0x7d])]),
    ])
      expect(() => decode(invalid)).toThrow();
  }
});

const v10 = read<
  Pick<
    EffectivePolicyBundleV10,
    "instanceId" | "deviceId" | "baselineRevision" | "issuedAt" | "signingKeyEpoch"
  > & {
    cases: {
      id: string;
      effectiveRevision: number;
      canonicalPayload: string;
      canonicalPayloadLength: number;
      canonicalPayloadSha256: string;
      signedBytesHex: string;
    }[];
  }
>("vectors/effective-policy-v10.json");
const taps = read<{ policy: EffectivePolicyBundleV8; report: unknown }>(
  "vectors/valid/managed-tap-trust-v1.json",
);

function syntheticSigner() {
  // These ephemeral test keys are never read from disk or used by a service.
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const point = publicKey.export({ format: "jwk" });
  const publicKeyText = Buffer.concat([
    Buffer.from([4]),
    Buffer.from(point.x ?? "", "base64url"),
    Buffer.from(point.y ?? "", "base64url"),
  ]).toString("base64url");
  const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  return {
    publicKey: publicKeyText,
    signature(bytes: Uint8Array) {
      const signature = sign("sha256", bytes, { key: privateKey, dsaEncoding: "ieee-p1363" });
      const half = signature.length / 2;
      const s = BigInt(`0x${signature.subarray(half).toString("hex")}`);
      if (s > order / 2n)
        Buffer.from((order - s).toString(16).padStart(half * 2, "0"), "hex").copy(signature, half);
      return signature.toString("base64url");
    },
  };
}
const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("base64url");
const wire = (value: unknown) => Buffer.from(JSON.stringify(value));

it("binds script v3 bytes to one v9 subject, v11 frame and exclusive validity window", () => {
  const fixture = read<{
    candidateRaw: string;
    bodyDigest: string;
    setDigest: string;
    maximumLifetimeSeconds: number;
    maximumConcurrentStarts: number;
    unsigned: EffectivePolicyBundleV11;
    canonicalPayload: string;
    signedBytesHex: string;
    invalid: { entry: number; key: string; value?: unknown }[];
  }>("vectors/effective-policy-v11.json");
  const claim = Buffer.from(fixture.candidateRaw);
  const candidate = decodeReaderCapabilityCandidateV9(claim);
  const caps = candidate.readerCapabilities;
  expect(readerCapabilityCandidateBodyDigestV9(claim)).toBe(fixture.bodyDigest);
  expect(readerCapabilitySetDigestV9(caps)).toBe(fixture.setDigest);
  expect(managedScriptMaximumLifetimeSecondsV3).toBe(fixture.maximumLifetimeSeconds);
  expect(managedScriptMaximumConcurrentStartsV3).toBe(fixture.maximumConcurrentStarts);
  expect(() => decodeReaderCapabilityCandidateV8(claim)).toThrow();
  expect(() =>
    readerCapabilityCandidateBodyDigestV9(
      Buffer.from(claim.toString().replace('"keyId":', '"keyId":null,"keyId":')),
    ),
  ).toThrow();
  const value = fixture.unsigned;
  const payload = canonicalizeEffectivePolicyPayloadV11(value.payload);
  expect(Buffer.from(payload).toString()).toBe(fixture.canonicalPayload);
  expect(decodeCanonicalEffectivePolicyPayloadV11(payload)).toEqual(value.payload);
  expect(() =>
    decodeCanonicalEffectivePolicyPayloadV11(Buffer.from(` ${fixture.canonicalPayload}`)),
  ).toThrow();
  const signed = buildEffectivePolicySignedBytesV11(value, caps);
  expect(Buffer.from(signed).toString("hex")).toBe(fixture.signedBytesHex);
  const signer = syntheticSigner();
  const envelope = {
    ...value,
    signatures: [{ epoch: value.signingKeyEpoch, signature: signer.signature(signed) }],
  };
  const raw = encodeEffectivePolicyTransportV11(envelope, caps);
  const context = {
    readerCapabilities: caps,
    deviceId: candidate.deviceId,
    instanceId: value.instanceId,
    signingKeyEpoch: value.signingKeyEpoch,
    publicKey: signer.publicKey,
  };
  const verified = authenticateEffectivePolicyV11(raw, context, value.issuedAt);
  const script = first(verified.envelope.payload.managedScripts ?? []);
  expect(script.scriptRevision).toBe(7);
  const assignment = { ...script, scriptId: script.sourceId, trigger: "assignment" as const };
  expect(() => validateManagedScriptsV3([script, assignment])).not.toThrow();
  expect(() =>
    validateManagedScriptsV3([script, { ...assignment, body: assignment.body.normalize("NFD") }]),
  ).toThrow();
  expect(verified.identity.effectiveRevision).toBe(value.effectiveRevision);
  const controls = read<{
    assignment: NonNullable<EffectivePolicyBundleV11["payload"]["versionLockAssignment"]>;
    validOffsetIssuedAt: string;
    leapIssuedAt: string;
    leapWithdrawalSignedBytesHex: string;
    invalidIssuedAt: string[];
    replacementBody: string;
    malformedEscape: string;
  }>("vectors/managed-script-v3-withdrawal.json");
  const { managedScripts: _entries, ...ordinary } = value.payload;
  const checkHead = (withdraw: boolean, issuedAt = controls.assignment.issuedAt) => {
    const effectiveRevision = controls.assignment.effectiveRevision + Number(withdraw);
    const versionLockAssignment = { ...controls.assignment, effectiveRevision, issuedAt };
    const nextPayload = {
      ...ordinary,
      versionLockAssignment,
      ...(withdraw
        ? {}
        : {
            managedScripts: [
              {
                ...assignment,
                scriptRevision: script.scriptRevision + 1,
                body: controls.replacementBody,
              },
            ],
          }),
    };
    const bytes = canonicalizeEffectivePolicyPayloadV11(nextPayload);
    const head = {
      ...value,
      effectiveRevision,
      payload: nextPayload,
      canonicalPayloadLength: bytes.length,
      canonicalPayloadSha256: sha(bytes),
    };
    const frame = buildEffectivePolicySignedBytesV11(head, caps);
    if (issuedAt === controls.leapIssuedAt) {
      expect(Buffer.from(frame).toString("hex")).toBe(controls.leapWithdrawalSignedBytesHex);
    }
    const signatures = [{ epoch: head.signingKeyEpoch, signature: signer.signature(frame) }];
    const transport = encodeEffectivePolicyTransportV11({ ...head, signatures }, caps);
    const result = authenticateEffectivePolicyV11(transport, context, value.issuedAt);
    expect(result.envelope.payload.versionLockAssignment).toEqual(versionLockAssignment);
    expect(result.envelope.payload.managedScripts === undefined).toBe(withdraw);
    expect(result.identity).toEqual({
      effectiveRevision,
      authenticatedEnvelopeDigest: sha(Buffer.concat([frame, wire(signatures)])),
    });
    expect(() =>
      authenticateEffectivePolicyV11(
        transport,
        { ...context, signingKeyEpoch: value.signingKeyEpoch + 1 },
        value.issuedAt,
      ),
    ).toThrow();
    for (const readerCapabilities of [
      caps.slice(1),
      [...caps].reverse(),
      [...caps, "managed-scripts-reader/v2"],
    ]) {
      expect(() =>
        authenticateEffectivePolicyV11(
          transport,
          { ...context, readerCapabilities },
          value.issuedAt,
        ),
      ).toThrow();
    }
    for (const invalid of controls.invalidIssuedAt) {
      const invalidPayload = {
        ...nextPayload,
        versionLockAssignment: { ...versionLockAssignment, issuedAt: invalid },
      };
      expect(() => canonicalizeEffectivePolicyPayloadV11(invalidPayload)).toThrow();
      if (issuedAt === controls.leapIssuedAt) {
        const changed = Buffer.from(Buffer.from(bytes).toString().replace(issuedAt, invalid));
        expect(() => decodeCanonicalEffectivePolicyPayloadV11(changed)).toThrow();
        const rebound = wire({
          ...head,
          payload: invalidPayload,
          signatures,
          canonicalPayloadSha256: sha(changed),
          canonicalPayloadLength: changed.length,
        });
        expect(() => decodeEffectivePolicyTransportV11(rebound, caps)).toThrow();
      }
    }
    return transport;
  };
  const populated = checkHead(false);
  expect(() =>
    authenticateEffectivePolicyV11(populated, context, script.expiresAt - 1),
  ).not.toThrow();
  const malformed = Buffer.from(
    Buffer.from(populated).toString().replace("\ufffd", controls.malformedEscape),
  );
  expect(malformed.equals(populated)).toBe(false);
  expect(() => authenticateEffectivePolicyV11(malformed, context, value.issuedAt)).toThrow();
  checkHead(true);
  checkHead(true, controls.validOffsetIssuedAt);
  checkHead(true, controls.leapIssuedAt);
  for (const now of [value.issuedAt - 1, script.expiresAt])
    expect(() => authenticateEffectivePolicyV11(raw, context, now)).toThrow();
  expect(() =>
    authenticateEffectivePolicyV11(raw, { ...context, deviceId: candidate.keyId }, value.issuedAt),
  ).toThrow();
  expect(() => decodeEffectivePolicyTransportV11(raw, caps.slice(1))).toThrow();
  expect(() => decodeEffectivePolicyTransportV9(raw, caps)).toThrow();
  for (const key of ['"body":"other","body":', '"other":true,"body":', '"Body":'])
    expect(() =>
      decodeEffectivePolicyTransportV11(
        Buffer.from(Buffer.from(raw).toString().replace('"body":', key)),
        caps,
      ),
    ).toThrow();
  const rebind = (canonical: string) => ({
    ...envelope,
    payload: JSON.parse(canonical),
    canonicalPayloadLength: Buffer.byteLength(canonical),
    canonicalPayloadSha256: sha(Buffer.from(canonical)),
  });
  for (const row of fixture.invalid) {
    const clone = JSON.parse(fixture.canonicalPayload);
    const entry = clone.managedScripts[row.entry];
    if (Object.hasOwn(row, "value")) entry[row.key] = row.value;
    else delete entry[row.key];
    const keys = new Set<string>();
    JSON.stringify(clone, (k, v) => {
      keys.add(k);
      return v;
    });
    expect(
      () =>
        decodeEffectivePolicyTransportV11(
          wire(rebind(JSON.stringify(clone, [...keys].sort()))),
          caps,
        ),
      row.key,
    ).toThrow();
  }
  const changed = encodeEffectivePolicyTransportV11(
    rebind(fixture.canonicalPayload.replace("é", "e\u0301")),
    caps,
  );
  expect(() => authenticateEffectivePolicyV11(changed, context, value.issuedAt)).toThrow();
  const atLimit = value.issuedAt + managedScriptMaximumLifetimeSecondsV3;
  const withExpiry = (expires: number) =>
    rebind(fixture.canonicalPayload.replace(String(script.expiresAt), String(expires)));
  expect(() => buildEffectivePolicySignedBytesV11(withExpiry(atLimit), caps)).not.toThrow();
  expect(() => buildEffectivePolicySignedBytesV11(withExpiry(atLimit + 1), caps)).toThrow();
  expect(() =>
    canonicalizeEffectivePolicyPayloadV11({
      ...value.payload,
      managedScripts: [
        { ...script, body: "é".repeat(managedScriptLimitsV1.adminBodyUTF8Bytes / 2 + 1) },
      ],
    }),
  ).toThrow();
});

type SharedPolicyCorpus = Parameters<typeof verifyEffectivePolicyIdentityV8>[1] & {
  cases: {
    id: string;
    transport: string;
    canonicalPayload: string;
    signedBytesHex: string;
    policyIdentity: ReturnType<typeof verifyEffectivePolicyIdentityV8>;
    extraOlderTransport: string;
    alteredOlderTransport: string;
  }[];
};

it("authenticates the same signed transports, frames and repair rows in both reader tiers", () => {
  const privateTap = read<SharedPolicyCorpus>("vectors/effective-policy-v8.json");
  const projection = read<SharedPolicyCorpus>("vectors/effective-policy-v10.json");
  expect(privateTap.cases).toHaveLength(4);
  expect(projection.cases).toHaveLength(6);
  for (const fixture of privateTap.cases) {
    const value = decodeEffectivePolicyTransportV8(
      Buffer.from(fixture.transport),
      privateTap.readerCapabilities,
    );
    const identity = verifyEffectivePolicyIdentityV8(value, privateTap);
    expect(identity, fixture.id).toEqual(fixture.policyIdentity);
    expect(Buffer.from(canonicalizeEffectivePolicyPayloadV8(value.payload)).toString()).toBe(
      fixture.canonicalPayload,
    );
    expect(
      Buffer.from(buildEffectivePolicySignedBytesV8(value, privateTap.readerCapabilities)).toString(
        "hex",
      ),
    ).toBe(fixture.signedBytesHex);
    for (const raw of [fixture.extraOlderTransport, fixture.alteredOlderTransport]) {
      expect(() =>
        decodeEffectivePolicyTransportV8(Buffer.from(raw), privateTap.readerCapabilities),
      ).toThrow();
      expect(() => verifyEffectivePolicyIdentityV8(JSON.parse(raw), privateTap)).toThrow();
    }
    if (fixture.id !== "populated") continue;
    const { authenticated } = read<{
      authenticated: {
        issuedCase: string;
        receivedAt: number;
        expectedRows: ReturnType<typeof deriveTapTrustRepairRowsV2>;
        cases: { id: string; transport: string; accept: boolean }[];
      };
    }>("vectors/tap-trust-application-report-v2.json");
    expect(authenticated.issuedCase).toBe(fixture.id);
    expect(authenticated.cases).toHaveLength(10);
    const context = {
      instanceId: value.instanceId,
      deviceId: value.deviceId,
      issuedAt: value.issuedAt,
      issuedPolicyIdentity: identity,
      tapTrust: value.payload.tapTrust,
      receivedAt: authenticated.receivedAt,
    };
    expect(deriveTapTrustRepairRowsV2(identity, context.tapTrust)).toEqual(
      authenticated.expectedRows,
    );
    for (const row of authenticated.cases) {
      const bind = () => {
        const report = decodeTapTrustApplicationReportV2(Buffer.from(row.transport));
        verifyTapTrustApplicationReportBindingV2(report, context);
        return report;
      };
      if (row.accept) {
        const report = bind();
        expect(
          decodeTapTrustApplicationReportV2(encodeTapTrustApplicationReportV2(report)),
        ).toEqual(report);
      } else {
        expect(bind, row.id).toThrow();
      }
    }
  }
  for (const fixture of projection.cases) {
    const value = decodeEffectivePolicyTransportV10(
      Buffer.from(fixture.transport),
      projection.readerCapabilities,
    );
    expect(verifyEffectivePolicyIdentityV10(value, projection), fixture.id).toEqual(
      fixture.policyIdentity,
    );
    expect(Buffer.from(canonicalizeEffectivePolicyPayloadV10(value.payload)).toString()).toBe(
      fixture.canonicalPayload,
    );
    expect(
      Buffer.from(
        buildEffectivePolicySignedBytesV10(value, projection.readerCapabilities),
      ).toString("hex"),
    ).toBe(fixture.signedBytesHex);
    for (const raw of [fixture.extraOlderTransport, fixture.alteredOlderTransport]) {
      expect(() =>
        decodeEffectivePolicyTransportV10(Buffer.from(raw), projection.readerCapabilities),
      ).toThrow();
      expect(() => verifyEffectivePolicyIdentityV10(JSON.parse(raw), projection)).toThrow();
    }
  }
});

it("binds all six v10 projection payloads to the shared signed bytes and a sole trusted signature", () => {
  const { cases, ...header } = v10;
  // Only copy envelope coordinates, not the fixture's metadata.
  const { instanceId, deviceId, baselineRevision, issuedAt, signingKeyEpoch } = header;
  const active = syntheticSigner();
  const old = syntheticSigner();
  const context = {
    instanceId,
    deviceId,
    signingKeyEpoch,
    publicKey: active.publicKey,
    readerCapabilities: pCaps,
  };
  for (const c of cases) {
    const unsigned: EffectivePolicyBundleV10 = {
      schemaId: effectivePolicySchemaIdV10,
      protocolVersion: effectivePolicyProtocolVersionV10,
      instanceId,
      deviceId,
      baselineRevision,
      issuedAt,
      signingKeyEpoch,
      effectiveRevision: c.effectiveRevision,
      payload: JSON.parse(c.canonicalPayload),
      canonicalPayloadLength: c.canonicalPayloadLength,
      canonicalPayloadSha256: c.canonicalPayloadSha256,
      signatures: [],
    };
    expect(
      Buffer.from(canonicalizeEffectivePolicyPayloadV10(unsigned.payload)).toString(),
      c.id,
    ).toBe(c.canonicalPayload);
    const signedBytes = buildEffectivePolicySignedBytesV10(unsigned, pCaps);
    expect(Buffer.from(signedBytes).toString("hex"), c.id).toBe(c.signedBytesHex);
    const signature = active.signature(signedBytes);
    const value = { ...unsigned, signatures: [{ epoch: signingKeyEpoch, signature }] };
    const raw = encodeEffectivePolicyTransportV10(value, pCaps);
    expect(decodeEffectivePolicyTransportV10(raw, pCaps)).toEqual(value);
    expect(verifyEffectivePolicyIdentityV10(value, context)).toEqual({
      effectiveRevision: c.effectiveRevision,
      authenticatedEnvelopeDigest: sha(
        Buffer.concat([
          signedBytes,
          Buffer.from(`[{"epoch":${signingKeyEpoch},"signature":"${signature}"}]`),
        ]),
      ),
    });
    expect(() =>
      verifyEffectivePolicyIdentityV10(value, { ...context, signingKeyEpoch: signingKeyEpoch + 1 }),
    ).toThrow();
    expect(() =>
      verifyEffectivePolicyIdentityV10(value, { ...context, publicKey: old.publicKey }),
    ).toThrow();
    expect(() =>
      verifyEffectivePolicyIdentityV10(value, { ...context, deviceId: instanceId }),
    ).toThrow();
    expect(() => decodeEffectivePolicyTransportV10(raw, tCaps)).toThrow();
    expect(() => decodeEffectivePolicyTransportV9(raw, pCaps)).toThrow();
    for (const older of [old.signature(signedBytes), signature]) {
      const extra = {
        ...value,
        signatures: [{ epoch: signingKeyEpoch - 1, signature: older }, ...value.signatures],
      };
      expect(() => encodeEffectivePolicyTransportV10(extra, pCaps)).toThrow();
      expect(() => decodeEffectivePolicyTransportV10(wire(extra), pCaps)).toThrow();
      expect(() => verifyEffectivePolicyIdentityV10(extra, context)).toThrow();
    }
    const changedFrame = { ...value, baselineRevision: baselineRevision + 1 };
    expect(decodeEffectivePolicyTransportV10(wire(changedFrame), pCaps)).toEqual(changedFrame);
    expect(() => verifyEffectivePolicyIdentityV10(changedFrame, context)).toThrow();
    expect(() => decodeEffectivePolicyTransportV10(wire(unsigned), pCaps)).toThrow();
    const { versionLockProjection, versionLockAssignment, ...payload } = value.payload;
    for (const invalid of [
      payload,
      { ...payload, versionLockProjection: null },
      { ...payload, versionLockProjection, versionCeilings: [] },
      { ...payload, versionLockProjection, managedScripts: [] },
      { ...payload, versionLockProjection, versionLockAssignment: null },
      ...(versionLockAssignment
        ? [
            { ...payload, versionLockProjection: "none", versionLockAssignment },
            {
              ...payload,
              versionLockProjection,
              versionLockAssignment: {
                ...versionLockAssignment,
                effectiveRevision: value.effectiveRevision + 1,
              },
            },
            {
              ...payload,
              versionLockProjection,
              versionLockAssignment: { ...versionLockAssignment, issuedAt: "2027-01-15T08:00:01Z" },
            },
            {
              ...payload,
              versionLockProjection,
              versionLockAssignment: {
                ...versionLockAssignment,
                issuedAt: "2027-01-15T08:00:00+00:00",
              },
            },
          ]
        : [{ ...payload, versionLockProjection: "assigned" }]),
    ]) {
      // Recommit to the changed payload so rejecting the stale hash cannot satisfy this check.
      const canonical = wire(sortMembers(invalid));
      expect(() =>
        decodeEffectivePolicyTransportV10(
          wire({
            ...value,
            payload: invalid,
            canonicalPayloadLength: canonical.length,
            canonicalPayloadSha256: sha(canonical),
          }),
          pCaps,
        ),
      ).toThrow();
    }
    const text = Buffer.from(raw).toString();
    for (const invalid of [
      text.replace('"versionLockProjection"', '"versionLockProjecti\\u006fn"'),
      text.replace(
        '"versionLockProjection":',
        '"versionLockProjection":"none","versionLockProjection":',
      ),
      text.replace(`"issuedAt":${issuedAt}`, `"issuedAt":${issuedAt}.0`),
      `${text} []`,
    ])
      expect(() => decodeEffectivePolicyTransportV10(Buffer.from(invalid), pCaps)).toThrow();
  }
});

function sortMembers(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortMembers);
  if (typeof value !== "object" || value === null) return value;
  const object = value as Record<string, unknown>;
  return Object.fromEntries(
    Object.keys(object)
      .sort()
      .map((key) => [key, sortMembers(object[key])]),
  );
}

it("authenticates v8 provenance and explicit empty withdrawal without allowing a deny or projection", () => {
  const { policy } = taps;
  const active = syntheticSigner();
  const { instanceId, deviceId, signingKeyEpoch } = policy;
  const context = {
    instanceId,
    deviceId,
    signingKeyEpoch,
    publicKey: active.publicKey,
    readerCapabilities: tCaps,
  };
  function commit(payload: EffectivePolicyBundleV8["payload"]) {
    const bytes = canonicalizeEffectivePolicyPayloadV8(payload);
    return { payload, canonicalPayloadLength: bytes.length, canonicalPayloadSha256: sha(bytes) };
  }
  const unsigned = { ...policy, ...commit(policy.payload), signatures: [] };
  const bytes = buildEffectivePolicySignedBytesV8(unsigned, tCaps);
  expect(Buffer.from(bytes).subarray(26, 29).toString("hex")).toBe("000108");
  const signature = active.signature(bytes);
  const signed = { ...unsigned, signatures: [{ epoch: signingKeyEpoch, signature }] };
  const raw = encodeEffectivePolicyTransportV8(signed, tCaps);
  expect(decodeEffectivePolicyTransportV8(raw, tCaps)).toEqual(signed);
  const identity = verifyEffectivePolicyIdentityV8(signed, context);
  expect(identity.authenticatedEnvelopeDigest).toBe(
    sha(Buffer.concat([bytes, wire(signed.signatures)])),
  );
  expect(() => decodeEffectivePolicyTransportV8(raw, pCaps)).toThrow();
  expect(() => decodeEffectivePolicyTransportV10(raw, pCaps)).toThrow();
  const extra = {
    ...signed,
    signatures: [
      { epoch: signingKeyEpoch - 1, signature: syntheticSigner().signature(bytes) },
      ...signed.signatures,
    ],
  };
  expect(() => decodeEffectivePolicyTransportV8(wire(extra), tCaps)).toThrow();
  expect(() => verifyEffectivePolicyIdentityV8(extra, context)).toThrow();
  const changed = {
    ...signed,
    ...commit({
      ...policy.payload,
      tapTrust: policy.payload.tapTrust.map((entry) => ({
        ...entry,
        sources: ["allowed-policy"] as const,
      })),
    }),
  };
  expect(() => verifyEffectivePolicyIdentityV8(changed, context)).toThrow();
  const empty = {
    ...unsigned,
    ...commit({ ...policy.payload, tapTrust: [] }),
    effectiveRevision: signed.effectiveRevision + 1,
  };
  const withdrew = {
    ...empty,
    signatures: [
      {
        epoch: signingKeyEpoch,
        signature: active.signature(buildEffectivePolicySignedBytesV8(empty, tCaps)),
      },
    ],
  };
  expect(
    decodeEffectivePolicyTransportV8(encodeEffectivePolicyTransportV8(withdrew, tCaps), tCaps)
      .payload.tapTrust,
  ).toEqual([]);
  expect(verifyEffectivePolicyIdentityV8(withdrew, context)).not.toEqual(identity);
  const { tapTrust, ...missing } = signed.payload;
  for (const payload of [
    missing,
    { ...missing, tapTrust: null },
    { ...signed.payload, localHomebrewWrites: "deny" },
    { ...signed.payload, versionLockProjection: "none" },
    { ...missing, tapTrust: [...tapTrust].reverse() },
  ])
    expect(() => decodeEffectivePolicyTransportV8(wire({ ...signed, payload }), tCaps)).toThrow();
});

it("binds private tap observations to exact remotes in signed subsequence order", () => {
  const { report } = read<{ report: Extract<TapTrustApplicationReportV2, { state: "verified" }> }>(
    "vectors/tap-trust-application-report-v2.json",
  );
  const context: TapTrustBindingContextV2 = {
    instanceId: taps.policy.instanceId,
    deviceId: taps.policy.deviceId,
    issuedPolicyIdentity: report.policyIdentity,
    tapTrust: taps.policy.payload.tapTrust,
    issuedAt: taps.policy.issuedAt,
    receivedAt: report.observedAt,
  };
  expect(deriveTapTrustRepairRowsV2(context.issuedPolicyIdentity, context.tapTrust)).toEqual(
    report.appliedTaps,
  );
  expect(decodeTapTrustApplicationReportV2(encodeTapTrustApplicationReportV2(report))).toEqual(
    report,
  );
  const { appliedTaps, ...header } = report;
  const unavailable = { ...header, state: "unavailable" } as const;
  for (const value of [
    report,
    { ...report, appliedTaps: appliedTaps.slice(1) },
    { ...report, appliedTaps: [] },
    unavailable,
  ]) {
    expect(() => verifyTapTrustApplicationReportBindingV2(value, context)).not.toThrow();
    expect(decodeTapTrustApplicationReportV2(encodeTapTrustApplicationReportV2(value))).toEqual(
      value,
    );
  }
  const firstPair = first(appliedTaps);
  for (const invalid of [
    header,
    { ...report, state: "unavailable" },
    { ...report, appliedTaps: [{ ...firstPair, identity: "example/tap" }] },
    {
      ...report,
      appliedTaps: [firstPair, { ...firstPair, remote: "https://git.example/elsewhere/tap.git" }],
    },
    taps.report,
  ])
    expect(() => decodeTapTrustApplicationReportV2(wire(invalid))).toThrow();
  expect(() => decodeTapTrustApplicationReportV1(wire(report))).toThrow();
  for (const invalid of [
    { ...report, appliedTaps: [...appliedTaps].reverse() },
    { ...report, appliedTaps: [{ ...firstPair, remote: "https://git.example/elsewhere/tap.git" }] },
    { ...report, appliedTaps: [{ ...firstPair, repairKey: sha(Buffer.from("other policy")) }] },
    {
      ...report,
      policyIdentity: {
        ...report.policyIdentity,
        effectiveRevision: report.policyIdentity.effectiveRevision + 1,
      },
    },
    { ...report, observedAt: context.issuedAt - 1 },
    { ...report, observedAt: context.receivedAt + 1 },
    { ...report, deviceId: context.instanceId },
  ]) {
    const decoded = decodeTapTrustApplicationReportV2(wire(invalid));
    expect(() => verifyTapTrustApplicationReportBindingV2(decoded, context)).toThrow();
  }
  const raw = Buffer.from(encodeTapTrustApplicationReportV2(report)).toString();
  const { outerIngressBytes } = read<{ outerIngressBytes: number }>(
    "schema/effective-policy-limits.v1.json",
  );
  const limit = raw.padEnd(outerIngressBytes, " ");
  expect(decodeTapTrustApplicationReportV2(Buffer.from(limit))).toEqual(report);
  expect(() => decodeTapTrustApplicationReportV2(Buffer.from(`${limit} `))).toThrow();
  for (const invalid of [
    raw.replace('"repairKey"', '"repairK\\u0065y"'),
    raw.replace('"repairKey":', '"repairKey":"duplicate","repairKey":'),
    raw.replace(`"observedAt":${report.observedAt}`, `"observedAt":${report.observedAt}.0`),
    `${raw} {}`,
  ])
    expect(() => decodeTapTrustApplicationReportV2(Buffer.from(invalid))).toThrow();
  const {
    $defs: {
      tapList: { maxItems },
    },
  } = read<{ $defs: { tapList: { maxItems: number } } }>("schema/tap-trust-limits.v1.json");
  const rows = Array.from({ length: maxItems + 1 }, (_, i) => ({
    ...firstPair,
    repairKey: sha(Buffer.from(`synthetic row ${i}`)),
  }));
  expect(
    decodeTapTrustApplicationReportV2(wire({ ...report, appliedTaps: rows.slice(1) })),
  ).toEqual({ ...report, appliedTaps: rows.slice(1) });
  expect(() => decodeTapTrustApplicationReportV2(wire({ ...report, appliedTaps: rows }))).toThrow();
});

it("accepts candidate v10 only as its exact ordered set", () => {
  const { cases } = read<CandidateVector>("vectors/reader-capability-candidate-v10.json");
  expect(cases.filter(({ result }) => result === "accept")).toHaveLength(2);
  for (const { id, rawJson, result, bodyDigest, setDigest } of cases) {
    const raw = Buffer.from(rawJson);
    if (result !== "accept") {
      expect(() => decodeReaderCapabilityCandidateV10(raw), id).toThrow();
      expect(() => readerCapabilityCandidateBodyDigestV10(raw), id).toThrow();
      continue;
    }
    const value = decodeReaderCapabilityCandidateV10(raw);
    expect(readerCapabilityCandidateBodyDigestV10(raw), id).toBe(bodyDigest);
    expect(readerCapabilitySetDigestV10(value.readerCapabilities), id).toBe(setDigest);
    expect(decodeReaderCapabilityCandidateV10(encodeReaderCapabilityCandidateV10(value))).toEqual(
      value,
    );
    expect(() => decodeReaderCapabilityCandidateV9(raw), id).toThrow();
    expect(() => decodeReaderCapabilityCandidateV8(raw), id).toThrow();
  }
});

it("accepts candidate v11 only as its exact ordered set", () => {
  const { cases } = read<CandidateVector>("vectors/reader-capability-candidate-v11.json");
  expect(cases.filter(({ result }) => result === "accept")).toHaveLength(2);
  for (const { id, rawJson, result, bodyDigest, setDigest } of cases) {
    const raw = Buffer.from(rawJson);
    if (result !== "accept") {
      expect(() => decodeReaderCapabilityCandidateV11(raw), id).toThrow();
      expect(() => readerCapabilityCandidateBodyDigestV11(raw), id).toThrow();
      continue;
    }
    const value = decodeReaderCapabilityCandidateV11(raw);
    expect(value.readerCapabilities).toEqual([
      "linux-formula-operations-reader/v1",
      "upgrade-safety-reader/v1",
      "version-ceilings-enforcement/v1",
      "version-locking-visibility/v1",
    ]);
    expect(readerCapabilityCandidateBodyDigestV11(raw), id).toBe(bodyDigest);
    expect(readerCapabilitySetDigestV11(value.readerCapabilities), id).toBe(setDigest);
    expect(decodeReaderCapabilityCandidateV11(encodeReaderCapabilityCandidateV11(value))).toEqual(
      value,
    );
    expect(() => decodeReaderCapabilityCandidateV10(raw), id).toThrow();
    expect(() => decodeReaderCapabilityCandidateV8(raw), id).toThrow();
  }
});

it("carries scripts, tap trust and locks in v12 and keeps lasting terms after script expiry", () => {
  const fixture = read<{
    readerCapabilities: string[];
    cases: {
      id: string;
      unsigned: EffectivePolicyBundleV12;
      canonicalPayload: string;
      signedBytesHex: string;
    }[];
    invalid: { id: string; set: Record<string, unknown>; remove: string[] }[];
  }>("vectors/effective-policy-v12.json");
  const caps = fixture.readerCapabilities;
  expect(fixture.cases).toHaveLength(4);
  const active = syntheticSigner();
  for (const { id, unsigned, canonicalPayload, signedBytesHex } of fixture.cases) {
    const payload = canonicalizeEffectivePolicyPayloadV12(unsigned.payload);
    expect(Buffer.from(payload).toString(), id).toBe(canonicalPayload);
    expect(decodeCanonicalEffectivePolicyPayloadV12(payload)).toEqual(unsigned.payload);
    expect(() =>
      decodeCanonicalEffectivePolicyPayloadV12(Buffer.from(` ${canonicalPayload}`)),
    ).toThrow();
    const bytes = buildEffectivePolicySignedBytesV12(unsigned, caps);
    expect(Buffer.from(bytes).toString("hex"), id).toBe(signedBytesHex);
    const signatures = [{ epoch: unsigned.signingKeyEpoch, signature: active.signature(bytes) }];
    const signed = { ...unsigned, signatures };
    const raw = encodeEffectivePolicyTransportV12(signed, caps);
    const context = {
      instanceId: unsigned.instanceId,
      deviceId: unsigned.deviceId,
      signingKeyEpoch: unsigned.signingKeyEpoch,
      publicKey: active.publicKey,
      readerCapabilities: caps,
    };
    const { envelope, identity } = authenticateEffectivePolicyV12(raw, context, unsigned.issuedAt);
    expect(envelope).toEqual(signed);
    expect(identity).toEqual({
      effectiveRevision: unsigned.effectiveRevision,
      authenticatedEnvelopeDigest: sha(Buffer.concat([bytes, wire(signatures)])),
    });
    expect(() => authenticateEffectivePolicyV12(raw, context, unsigned.issuedAt - 1)).toThrow();
    const expiry = unsigned.payload.managedScripts?.[0]?.expiresAt;
    if (expiry !== undefined) {
      expect(() => authenticateEffectivePolicyV12(raw, context, expiry - 1)).not.toThrow();
      expect(() => authenticateEffectivePolicyV12(raw, context, expiry)).toThrow();
    }
    const standing = authenticateStandingPolicyV12(raw, context);
    expect(standing.identity).toEqual(identity);
    expect(Object.hasOwn(standing.payload, "managedScripts")).toBe(false);
    expect(standing.payload.tapTrust).toEqual(unsigned.payload.tapTrust);
    expect(standing.payload.versionLockProjection).toBe(unsigned.payload.versionLockProjection);
    for (const readerCapabilities of [
      ...caps.map((token) => caps.filter((other) => other !== token)),
      [...caps].reverse(),
      [...caps, "version-locking-visibility/v2"],
    ]) {
      const partial = { ...context, readerCapabilities };
      expect(() => authenticateStandingPolicyV12(raw, partial)).toThrow();
      expect(() => authenticateEffectivePolicyV12(raw, partial, unsigned.issuedAt)).toThrow();
    }
    for (const wrong of [
      { ...context, deviceId: context.instanceId },
      { ...context, signingKeyEpoch: context.signingKeyEpoch + 1 },
      { ...context, publicKey: syntheticSigner().publicKey },
    ])
      expect(() => authenticateStandingPolicyV12(raw, wrong)).toThrow();
    expect(() => decodeEffectivePolicyTransportV11(raw, caps)).toThrow();
    const text = Buffer.from(raw).toString();
    for (const member of ['"tapTrust":[],"tapTrust":', '"unknown":0,"tapTrust":', '"TapTrust":'])
      expect(() =>
        decodeEffectivePolicyTransportV12(Buffer.from(text.replace('"tapTrust":', member)), caps),
      ).toThrow();

    // The observation is later than any script can live, so evidence outlasts script expiry.
    const observedAt = unsigned.issuedAt + managedScriptMaximumLifetimeSecondsV3 + 1;
    const rows = unsigned.payload.tapTrust.map(({ identity: tap, remote }) => ({
      repairKey: createHash("sha256")
        .update("brewmdm.tap-trust-repair.v2")
        .update(Buffer.from([0]))
        .update(Buffer.from(identity.authenticatedEnvelopeDigest, "base64url"))
        .update(tap)
        .digest("base64url"),
      remote,
    }));
    const report = (appliedTaps = rows): TapTrustApplicationReportV2 => ({
      schemaId: "urn:brewmdm:protocol:tap-trust-application-report:v2",
      protocolVersion: 2,
      instanceId: unsigned.instanceId,
      deviceId: unsigned.deviceId,
      policyIdentity: identity,
      observedAt,
      state: "verified",
      appliedTaps,
    });
    const bind = (value: TapTrustApplicationReportV2, receivedAt = observedAt) => {
      // Prove the report is well formed, so only the binding can refuse it.
      const parsed = decodeTapTrustApplicationReportV2(encodeTapTrustApplicationReportV2(value));
      return () => verifyTapTrustApplicationReportBindingV12(parsed, standing, receivedAt);
    };
    const [first, second] = rows;
    expect(bind(report())).not.toThrow();
    expect(bind(report([]))).not.toThrow();
    expect(bind(report(), observedAt - 1)).toThrow();
    expect(bind({ ...report(), observedAt: unsigned.issuedAt - 1 })).toThrow();
    expect(bind({ ...report(), deviceId: unsigned.instanceId })).toThrow();
    const newer = { ...identity, effectiveRevision: identity.effectiveRevision + 1 };
    expect(bind({ ...report(), policyIdentity: newer })).toThrow();
    const remote = "https://git.example/example/tools.git";
    expect(bind(report([{ repairKey: unsigned.canonicalPayloadSha256, remote }]))).toThrow();
    if (first && second) {
      expect(bind(report([second]))).not.toThrow();
      expect(bind(report([second, first]))).toThrow();
      expect(bind(report([{ ...first, remote: second.remote }]))).toThrow();
    }
  }

  const [base] = fixture.cases;
  if (!base) throw new Error("missing v12 case");
  const signature = active.signature(Buffer.from("shape only"));
  const rebound = (set: Record<string, unknown>, remove: readonly string[]) => {
    const payload: Record<string, unknown> = { ...base.unsigned.payload, ...set };
    for (const member of remove) delete payload[member];
    const bytes = wire(sortMembers(payload));
    return wire({
      ...base.unsigned,
      payload,
      canonicalPayloadLength: bytes.length,
      canonicalPayloadSha256: sha(bytes),
      signatures: [{ epoch: base.unsigned.signingKeyEpoch, signature }],
    });
  };
  // The unchanged control proves that no row below is refused for a stale commitment.
  expect(() => decodeEffectivePolicyTransportV12(rebound({}, []), caps)).not.toThrow();
  expect(fixture.invalid.length).toBeGreaterThan(0);
  for (const { id, set, remove } of fixture.invalid)
    expect(() => decodeEffectivePolicyTransportV12(rebound(set, remove), caps), id).toThrow();
});
