import { createPublicKey, type KeyObject, verify } from "node:crypto";

/** Load an uncompressed SEC1 point after the caller checks its wire format. */
export function loadP256PublicKey(point: Uint8Array): KeyObject {
  const coordinateBytes = (point.length - 1) / 2;
  return createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(point.subarray(1, 1 + coordinateBytes)).toString("base64url"),
      y: Buffer.from(point.subarray(1 + coordinateBytes)).toString("base64url"),
    },
  });
}

/** Verify with Node; the caller owns signature validation and error translation. */
export function verifyP256P1363(
  key: KeyObject,
  signed: Uint8Array,
  signature: Uint8Array,
): boolean {
  return verify("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, signature);
}
