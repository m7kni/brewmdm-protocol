import type { HomebrewInventoryProtocolErrorCode } from "./generated.js";

export type HomebrewInventoryProtocolErrorCategory = HomebrewInventoryProtocolErrorCode;

export type HomebrewInventoryProtocolLimit =
  | "ingressBytes.content"
  | "ingressBytes.metadata"
  | "ingressBytes.snapshot"
  | "ingressBytes.snapshotV2"
  | "nestingDepth"
  | "aggregateJsonNodes"
  | "stringUtf8Bytes"
  | "licenseExpressionUtf8Bytes"
  | "packageRecords"
  | "installedVersionsPerFormula"
  | "installedVersionRecords"
  | "canonicalContentBytes";

export class HomebrewInventoryProtocolError extends Error {
  readonly code: HomebrewInventoryProtocolErrorCode;
  readonly path: readonly (string | number)[];
  declare readonly limit?: HomebrewInventoryProtocolLimit;

  constructor(
    code: HomebrewInventoryProtocolErrorCode,
    options: {
      readonly path?: readonly (string | number)[];
      readonly limit?: HomebrewInventoryProtocolLimit;
    } = {},
  ) {
    const path = options.path ?? [];
    const limit = options.limit === undefined ? "" : ` (${options.limit})`;
    const location = path.length === 0 ? "" : ` at ${path.map(String).join(".")}`;
    super(`Homebrew inventory protocol ${code}${limit}${location}`);
    this.name = "HomebrewInventoryProtocolError";
    this.code = code;
    this.path = Object.freeze([...path]);
    if (options.limit !== undefined) this.limit = options.limit;
  }

  get category(): HomebrewInventoryProtocolErrorCategory {
    return this.code;
  }
}
