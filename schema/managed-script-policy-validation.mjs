import { createHash, verify } from "node:crypto";

// The P-256 group order is a curve parameter, not a configurable policy limit.
const p256Order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function strictP1363(signature, byteLength) {
  const bytes = Buffer.from(signature, "base64url");
  if (bytes.length !== byteLength || bytes.toString("base64url") !== signature) return false;
  const half = byteLength / 2;
  const r = BigInt(`0x${bytes.subarray(0, half).toString("hex")}`);
  const s = BigInt(`0x${bytes.subarray(half).toString("hex")}`);
  return r > 0n && r < p256Order && s > 0n && s <= p256Order / 2n;
}

// Schema member names are ASCII. Array order and string contents are preserved.
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function signaturePreimage(bundle, digest, length, limits) {
  function uint64(value) {
    const bytes = Buffer.alloc(limits.unsignedIntegerFrameBytes);
    bytes.writeBigUInt64BE(BigInt(value));
    return bytes;
  }
  const frames = [
    Buffer.from("brewmdm.effective-policy"),
    Buffer.from([bundle.protocolVersion]),
    Buffer.from(bundle.instanceId.replaceAll("-", ""), "hex"),
    Buffer.from(bundle.deviceId.replaceAll("-", ""), "hex"),
    uint64(bundle.baselineRevision),
    uint64(bundle.effectiveRevision),
    uint64(bundle.signingKeyEpoch),
    uint64(bundle.issuedAt),
    digest,
    uint64(length),
  ];
  return Buffer.concat(
    frames.flatMap((bytes) => {
      const header = Buffer.alloc(limits.frameLengthBytes);
      header.writeUInt16BE(bytes.length);
      return [header, bytes];
    }),
  );
}

// Conformance oracle for parsed script policy vectors, not a raw decoder or consumer API.
// Trust is supplied independently: UUIDs, active epoch, validated P-256 key,
// and already authenticated reader capabilities. No content is evaluated.
export function managedScriptPolicyRefusal(
  bundle,
  trust,
  { validateShape, script, envelope, authority },
) {
  if (!validateShape(bundle)) return "schema";
  if (bundle.protocolVersion === 11) {
    if (
      !authority ||
      trust?.candidate?.deviceId !== bundle.deviceId ||
      !authority.validateReader(trust.candidate)
    )
      return "reader-capability";
    if (!Number.isSafeInteger(trust.now) || trust.now < bundle.issuedAt) return "script-time";
  } else {
    const capability =
      bundle.protocolVersion === 6 ? "managed-scripts-reader/v2" : "managed-scripts-reader/v1";
    if (!trust?.capabilities?.includes(capability)) return "reader-capability";
  }
  if (
    bundle.instanceId !== trust.instanceId ||
    bundle.deviceId !== trust.deviceId ||
    bundle.signingKeyEpoch !== trust.signingKeyEpoch
  ) {
    return "pinned-context";
  }

  const signatures = bundle.signatures;
  const selected = signatures.at(-1);
  if (
    selected.epoch !== trust.signingKeyEpoch ||
    signatures.some(({ epoch }, index) => index > 0 && epoch <= signatures[index - 1].epoch)
  ) {
    return "signer-epoch";
  }
  if (signatures.some(({ signature }) => !strictP1363(signature, envelope.signatureBytes))) {
    return "signature-encoding";
  }

  const sources = new Map();
  let previousId = "";
  for (const entry of bundle.payload.managedScripts ?? []) {
    const { scriptId, purpose, body } = entry;
    if (scriptId <= previousId) return "script-order";
    if (bundle.protocolVersion === 11) {
      if ((entry.trigger === "assignment") !== (entry.sourceId === scriptId))
        return "script-source";
      const content = canonical([
        entry.scriptRevision,
        purpose,
        entry.interpreter,
        entry.executionContext,
        body,
        entry.runLimits,
        entry.attribute ?? null,
      ]);
      if (sources.has(entry.sourceId) && sources.get(entry.sourceId) !== content)
        return "script-source";
      sources.set(entry.sourceId, content);
      const lifetime = entry.expiresAt - bundle.issuedAt;
      if (!authority.validateLifetime(lifetime) || trust.now >= entry.expiresAt)
        return "script-time";
    }
    previousId = scriptId;
    if (
      !body.isWellFormed() ||
      Buffer.byteLength(body, "utf8") > script[`${purpose}Body`].maxLength
    ) {
      return "script-body-bytes";
    }
  }

  const payload = Buffer.from(canonical(bundle.payload), "utf8");
  if (payload.length > envelope.canonicalPayloadBytes) return "payload-budget";
  const digest = createHash("sha256").update(payload).digest();
  if (
    payload.length !== bundle.canonicalPayloadLength ||
    digest.toString("base64url") !== bundle.canonicalPayloadSha256
  ) {
    return "payload-binding";
  }
  const preimage = signaturePreimage(bundle, digest, payload.length, envelope);
  const signature = Buffer.from(selected.signature, "base64url");
  return verify("sha256", preimage, { key: trust.publicKey, dsaEncoding: "ieee-p1363" }, signature)
    ? null
    : "signature";
}
