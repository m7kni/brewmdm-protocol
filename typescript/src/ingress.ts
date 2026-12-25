import { decodeStrictJSONValue, StrictJsonPreflightError } from "./strict-json-preflight.js";
import { HomebrewInventoryProtocolError } from "./errors.js";
import type {
  HomebrewInventoryContentV1,
  HomebrewInventoryMetadataV1,
  HomebrewInventorySnapshotV1,
  HomebrewInventorySnapshotV2,
} from "./generated.js";
import { homebrewInventoryProtocolLimits } from "./generated.js";
import {
  parseHomebrewInventoryContentV1,
  parseHomebrewInventoryMetadataV1,
  verifyHomebrewInventorySnapshotV1,
} from "./reference.js";
import { verifyHomebrewInventorySnapshotV2 } from "./homebrew-inventory-v2.js";

function decodeJson(
  bytes: Uint8Array,
  maximumBytes: number,
  limit:
    | "ingressBytes.content"
    | "ingressBytes.metadata"
    | "ingressBytes.snapshot"
    | "ingressBytes.snapshotV2",
): unknown {
  try {
    return decodeStrictJSONValue(bytes, {
      maximumBytes,
      nestingDepth: homebrewInventoryProtocolLimits.nestingDepth,
      aggregateJsonNodes: homebrewInventoryProtocolLimits.aggregateJsonNodes,
      rejectUnpairedSurrogates: false,
    });
  } catch (error) {
    if (error instanceof StrictJsonPreflightError) {
      if (error.code === "limit-exceeded") {
        if (error.limit === "nestingDepth") {
          throw new HomebrewInventoryProtocolError("limit-exceeded", { limit: "nestingDepth" });
        }
        if (error.limit === "aggregateJsonNodes") {
          throw new HomebrewInventoryProtocolError("limit-exceeded", {
            limit: "aggregateJsonNodes",
          });
        }
        throw new HomebrewInventoryProtocolError("limit-exceeded", { limit });
      }
      throw new HomebrewInventoryProtocolError(error.code);
    }
    throw new HomebrewInventoryProtocolError("invalid-json");
  }
}

export async function decodeHomebrewInventorySnapshotV2(
  bytes: Uint8Array,
): Promise<HomebrewInventorySnapshotV2> {
  return verifyHomebrewInventorySnapshotV2(
    decodeJson(
      bytes,
      homebrewInventoryProtocolLimits.ingressBytes.snapshotV2,
      "ingressBytes.snapshotV2",
    ),
  );
}

export function decodeHomebrewInventoryContentV1(bytes: Uint8Array): HomebrewInventoryContentV1 {
  return parseHomebrewInventoryContentV1(
    decodeJson(bytes, homebrewInventoryProtocolLimits.ingressBytes.content, "ingressBytes.content"),
  );
}

export function decodeHomebrewInventoryMetadataV1(bytes: Uint8Array): HomebrewInventoryMetadataV1 {
  return parseHomebrewInventoryMetadataV1(
    decodeJson(
      bytes,
      homebrewInventoryProtocolLimits.ingressBytes.metadata,
      "ingressBytes.metadata",
    ),
  );
}

export async function decodeHomebrewInventorySnapshotV1(
  bytes: Uint8Array,
): Promise<HomebrewInventorySnapshotV1> {
  return verifyHomebrewInventorySnapshotV1(
    decodeJson(
      bytes,
      homebrewInventoryProtocolLimits.ingressBytes.snapshot,
      "ingressBytes.snapshot",
    ),
  );
}
