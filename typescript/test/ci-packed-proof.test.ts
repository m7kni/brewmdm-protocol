import { expect, it } from "vitest";

it.skipIf(process.env["GITHUB_ACTIONS"] !== "true")(
  "disposable packed TypeScript failure control",
  () => {
    expect(false, "synthetic packed TypeScript failure").toBe(true);
  },
);
