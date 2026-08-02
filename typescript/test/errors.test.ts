import { describe, expect, it } from "vitest";
import {
  HomebrewInventoryProtocolError,
  homebrewInventoryProtocolErrorCodes,
  parseHomebrewInventoryContentV1,
} from "../src/index.js";

describe("stable protocol errors", () => {
  it("exports the five frozen codes and returns code as the stable error field", () => {
    expect(homebrewInventoryProtocolErrorCodes).toEqual([
      "invalid-json",
      "duplicate-key",
      "limit-exceeded",
      "invalid-content",
      "digest-mismatch",
    ]);
    try {
      parseHomebrewInventoryContentV1(null);
      throw new Error("Expected protocol error");
    } catch (error) {
      expect(error).toBeInstanceOf(HomebrewInventoryProtocolError);
      expect(error).toMatchObject({ code: "invalid-content", path: [] });
      expect(Object.keys(error as object).sort()).toEqual(["code", "name", "path"]);
    }
  });
});
