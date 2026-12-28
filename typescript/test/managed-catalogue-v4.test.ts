import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  catalogueLimitsV1,
  type ManagedCatalogueItemV4,
  type ManagedCatalogueStoreItemV4,
} from "../src/index.js";

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/managed-catalogue-v4.json", import.meta.url), "utf8"),
);

describe("managed catalogue v4 models", () => {
  it("type the install state of both kinds of item", () => {
    const item: ManagedCatalogueItemV4 = {
      itemId: "55555555-5555-4555-8555-555555555555",
      displayName: "Synthetic Utility",
      offerId: "66666666-6666-4666-8666-666666666666",
      revisionId: "77777777-7777-4777-8777-777777777777",
      targetVersion: "1.0",
      approval: "not-required",
      installState: "not-installed",
      requestAvailable: true,
      request: null,
    };
    expect(vectors.queryResponse.items[1]).toEqual(item);
    const store: ManagedCatalogueStoreItemV4 = {
      itemId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      displayName: "Synthetic Store Utility",
      offerId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      appStoreId: "987654321",
      installState: "up-to-date",
      installedVersion: "3.4",
      requestAvailable: false,
      request: null,
    };
    expect(vectors.queryResponse.storeItems[1]).toEqual(store);
  });

  it("apply the limits file's v4 bound", () => {
    expect(catalogueLimitsV1.managedPageV4ResponseBytesMaximum).toBe(4194304);
  });
});
