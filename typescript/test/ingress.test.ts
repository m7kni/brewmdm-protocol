import { describe, expect, it } from "vitest";
import {
  decodeHomebrewInventoryContentV1,
  HomebrewInventoryProtocolError,
  homebrewInventoryProtocolLimits,
} from "../src/index.js";

const encoder = new TextEncoder();

function expectError(
  action: () => unknown,
  category: string,
  limit?: string,
): HomebrewInventoryProtocolError {
  try {
    action();
    throw new Error("Expected protocol error");
  } catch (error) {
    expect(error).toBeInstanceOf(HomebrewInventoryProtocolError);
    expect(error).toMatchObject({ category, ...(limit === undefined ? {} : { limit }) });
    return error as HomebrewInventoryProtocolError;
  }
}

const minimalContentText =
  '{"hashRevision":"brewmdm.homebrew-inventory-content/v1.1","sourceFormat":"homebrew-info-json-v2","formulae":[],"casks":[]}';

describe("byte-oriented ingress", () => {
  it("accepts insignificant whitespace and arbitrary object-member order", () => {
    const decoded = decodeHomebrewInventoryContentV1(
      encoder.encode(
        ' { "casks" : [ ], "formulae" : [], "sourceFormat" : "homebrew-info-json-v2", "hashRevision" : "brewmdm.homebrew-inventory-content/v1.1" }\n',
      ),
    );
    expect(decoded).toEqual(JSON.parse(minimalContentText));
  });

  it("rejects duplicate decoded member names and invalid UTF-8", () => {
    const duplicate = minimalContentText.replace('"casks":[]', '"casks":[],"\\u0063asks":[]');
    expectError(() => decodeHomebrewInventoryContentV1(encoder.encode(duplicate)), "duplicate-key");
    expectError(() => decodeHomebrewInventoryContentV1(Uint8Array.of(0xff)), "invalid-json");
    expectError(
      () => decodeHomebrewInventoryContentV1(encoder.encode(`\uFEFF${minimalContentText}`)),
      "invalid-json",
    );
  });

  it("rejects content ingress bytes before decoding the oversized body", () => {
    const bytes = new Uint8Array(homebrewInventoryProtocolLimits.ingressBytes.content + 1);
    bytes.fill(0xff);
    const error = expectError(
      () => decodeHomebrewInventoryContentV1(bytes),
      "limit-exceeded",
      "ingressBytes.content",
    );
    expect(error.path).toEqual([]);
  });

  it("rejects nesting depth during JSON preflight", () => {
    const nested = `${"[".repeat(9)}null${"]".repeat(9)}`;
    expectError(
      () => decodeHomebrewInventoryContentV1(encoder.encode(nested)),
      "limit-exceeded",
      "nestingDepth",
    );
  });

  it("rejects aggregate nodes during JSON preflight", () => {
    const tooManyNodes = `[${"null,".repeat(1_000_000)}null]`;
    expectError(
      () => decodeHomebrewInventoryContentV1(encoder.encode(tooManyNodes)),
      "limit-exceeded",
      "aggregateJsonNodes",
    );
  });
});
