import { describe, expect, it } from "vitest";
import { buildEffectivePolicySignedBytesV2 } from "../src/effective-policy.js";

describe("instance-bound policy v2", () => {
  it("exposes only the deliberate v2 signed-frame constructor", () => {
    expect(buildEffectivePolicySignedBytesV2).toBeTypeOf("function");
  });
});
