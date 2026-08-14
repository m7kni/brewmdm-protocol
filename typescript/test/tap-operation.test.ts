import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildTapOperationOfferV1,
  decodeTapOperationOfferV1,
  decodeTapOperationRequestV1,
  type TapOperationOfferV1,
} from "../src/tap-operation.js";

const vector = (name: string): Uint8Array =>
  readFileSync(new URL(`../vectors/${name}`, import.meta.url));
const protocolVector = (name: string): Uint8Array =>
  readFileSync(new URL(`../../vectors/${name}`, import.meta.url));

describe("tap operation v1", () => {
  it("comprehends the shared request and offer fields", () => {
    const request = decodeTapOperationRequestV1(vector("tap-operation-request-v1.json"));
    expect(request.tap.name).toBe("brewmdm/tools");
    expect(request.tap.gitRemoteURL).toBe("https://github.com/brewmdm/homebrew-tools.git");
    expect(request.tap.credentialHandoff).toBe("none");
    const offer = decodeTapOperationOfferV1(vector("tap-operation-offer-v1.json"));
    expect(offer.tap.connectionTrust).toBe("https-system-pki-same-origin/v1");
    const { schemaId: _schema, protocolVersion: _version, offerDigest: _digest, ...draft } = offer;
    expect(buildTapOperationOfferV1(draft)).toEqual(offer);
  });

  it("agrees with the shared public remote vectors", () => {
    const corpus = JSON.parse(
      new TextDecoder().decode(protocolVector("tap-public-remotes-v1.json")),
    ) as {
      id: string;
      remote: string;
      expected: "accept" | "reject";
      reason: string;
    }[];
    const source = JSON.parse(
      new TextDecoder().decode(vector("tap-operation-request-v1.json")),
    ) as Record<string, unknown>;
    for (const item of corpus) {
      const tap = source.tap as Record<string, unknown>;
      const request = { ...source, tap: { ...tap, gitRemoteURL: item.remote } };
      const decode = () =>
        decodeTapOperationRequestV1(new TextEncoder().encode(JSON.stringify(request)));
      if (item.expected === "accept") expect(decode, `${item.id}: ${item.reason}`).not.toThrow();
      else expect(decode, `${item.id}: ${item.reason}`).toThrow("invalid tap operation");
    }
  });

  it.each([
    "http://github.com/brewmdm/homebrew-tools.git",
    "https://user@github.com/brewmdm/homebrew-tools.git",
    "https://github.com:443/brewmdm/homebrew-tools.git",
    "https://github.com/brewmdm/homebrew-tools.git?token=x",
    "https://github.com/brewmdm/homebrew-tools.git#main",
    "https://127.0.0.1/brewmdm/homebrew-tools.git",
    "https://localhost/brewmdm/homebrew-tools.git",
    "https://git.local/brewmdm/homebrew-tools.git",
    "https://github.com/brewmdm//homebrew-tools.git",
    "https://github.com/brewmdm/../homebrew-tools.git",
    "https://github.com/brewmdm/%68omebrew-tools.git",
    "https://GitHub.com/brewmdm/homebrew-tools.git",
  ])("rejects non-public or noncanonical remote %s", (gitRemoteURL) => {
    const valid = JSON.parse(
      new TextDecoder().decode(vector("tap-operation-offer-v1.json")),
    ) as TapOperationOfferV1;
    const invalid = { ...valid, tap: { ...valid.tap, gitRemoteURL } };
    expect(() =>
      decodeTapOperationOfferV1(new TextEncoder().encode(JSON.stringify(invalid))),
    ).toThrow("invalid tap operation");
  });

  it("rejects any credential member and noncanonical unsigned integers", () => {
    const request = JSON.parse(
      new TextDecoder().decode(vector("tap-operation-request-v1.json")),
    ) as Record<string, unknown>;
    const tap = request.tap as Record<string, unknown>;
    tap.credential = "forbidden";
    expect(() =>
      decodeTapOperationRequestV1(new TextEncoder().encode(JSON.stringify(request))),
    ).toThrow("invalid tap operation");
    const raw = new TextDecoder().decode(vector("tap-operation-request-v1.json"));
    for (const malformed of [
      raw.replace('"protocolVersion": 1', '"protocolVersion": 1.0'),
      raw.replace('"protocolVersion": 1', '"protocolVersion": 1e0'),
      raw.replace('"createdAt": 1770768000', '"createdAt": 1770768000.0'),
    ]) {
      expect(() => decodeTapOperationRequestV1(new TextEncoder().encode(malformed))).toThrow(
        "invalid tap operation",
      );
    }
  });
});
