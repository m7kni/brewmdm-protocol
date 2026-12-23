import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  catalogueLimitsV1,
  type ManagedCatalogueItemV2,
  type ManagedCatalogueStoreItemV3,
  type ManagedCatalogueStoreSelectionRequestV3,
} from "../src/index.js";

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/managed-catalogue-v3.json", import.meta.url), "utf8"),
);

describe("managed catalogue v3 models", () => {
  it("type every member of the shared records", () => {
    const item: ManagedCatalogueItemV2 = vectors.queryResponse.items[0];
    const store: Required<ManagedCatalogueStoreItemV3> = {
      itemId: "88888888-8888-4888-8888-888888888888",
      displayName: "Synthetic Store App",
      offerId: "99999999-9999-4999-8999-999999999999",
      appStoreId: "1234567890",
      requestAvailable: false,
      request: {
        id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        source: "licensed-store",
        itemId: "88888888-8888-4888-8888-888888888888",
        offerId: "99999999-9999-4999-8999-999999999999",
        appStoreId: "1234567890",
        requestedAt: "2026-01-01T12:30:00Z",
        state: "awaiting-licence",
        stateAt: "2026-01-01T12:30:00Z",
        reason: null,
      },
      description: item.description ?? "",
      category: item.category ?? "",
      iconPng: item.iconPng ?? "",
    };
    expect(vectors.queryResponse.storeItems[0]).toEqual(store);
    const selection: ManagedCatalogueStoreSelectionRequestV3 = {
      schemaVersion: 3,
      source: "licensed-store",
      itemId: store.itemId,
      offerId: store.offerId,
      localUser: { kind: "local-macos-user", uid: 501, auditSessionId: 17 },
    };
    expect(vectors.storeSelectionRequest).toEqual(selection);
  });

  it("apply the limits file's v3 bounds", () => {
    expect(catalogueLimitsV1.managedAppStoreIdUtf8BytesMaximum).toBe(20);
    expect(catalogueLimitsV1.managedPageV3ResponseBytesMaximum).toBe(4194304);
  });
});
