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

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function invalidJson(): never {
  throw new HomebrewInventoryProtocolError("invalid-json");
}

class JsonPreflight {
  private index = 0;
  private nodes = 0;

  constructor(private readonly text: string) {}

  run(): void {
    this.skipWhitespace();
    this.parseValue(0);
    this.skipWhitespace();
    if (this.index !== this.text.length) invalidJson();
  }

  private parseValue(containerDepth: number): void {
    this.nodes += 1;
    if (this.nodes > homebrewInventoryProtocolLimits.aggregateJsonNodes) {
      throw new HomebrewInventoryProtocolError("limit-exceeded", {
        limit: "aggregateJsonNodes",
      });
    }
    const current = this.text[this.index];
    if (current === "{") {
      this.parseObject(containerDepth + 1);
      return;
    }
    if (current === "[") {
      this.parseArray(containerDepth + 1);
      return;
    }
    if (current === '"') {
      this.scanString();
      return;
    }
    if (current === "t") {
      this.consumeLiteral("true");
      return;
    }
    if (current === "f") {
      this.consumeLiteral("false");
      return;
    }
    if (current === "n") {
      this.consumeLiteral("null");
      return;
    }
    this.scanNumber();
  }

  private checkDepth(depth: number): void {
    if (depth > homebrewInventoryProtocolLimits.nestingDepth) {
      throw new HomebrewInventoryProtocolError("limit-exceeded", {
        limit: "nestingDepth",
      });
    }
  }

  private parseObject(depth: number): void {
    this.checkDepth(depth);
    this.index += 1;
    this.skipWhitespace();
    const keys = new Set<string>();
    if (this.text[this.index] === "}") {
      this.index += 1;
      return;
    }
    for (;;) {
      if (this.text[this.index] !== '"') invalidJson();
      const token = this.scanString();
      let key: string;
      try {
        key = JSON.parse(token) as string;
      } catch {
        invalidJson();
      }
      if (keys.has(key)) throw new HomebrewInventoryProtocolError("duplicate-key");
      keys.add(key);
      this.skipWhitespace();
      if (this.text[this.index] !== ":") invalidJson();
      this.index += 1;
      this.skipWhitespace();
      this.parseValue(depth);
      this.skipWhitespace();
      const separator = this.text[this.index];
      if (separator === "}") {
        this.index += 1;
        return;
      }
      if (separator !== ",") invalidJson();
      this.index += 1;
      this.skipWhitespace();
    }
  }

  private parseArray(depth: number): void {
    this.checkDepth(depth);
    this.index += 1;
    this.skipWhitespace();
    if (this.text[this.index] === "]") {
      this.index += 1;
      return;
    }
    for (;;) {
      this.parseValue(depth);
      this.skipWhitespace();
      const separator = this.text[this.index];
      if (separator === "]") {
        this.index += 1;
        return;
      }
      if (separator !== ",") invalidJson();
      this.index += 1;
      this.skipWhitespace();
    }
  }

  private scanString(): string {
    const start = this.index;
    this.index += 1;
    while (this.index < this.text.length) {
      const current = this.text.charCodeAt(this.index);
      if (current === 0x22) {
        this.index += 1;
        return this.text.slice(start, this.index);
      }
      if (current <= 0x1f) invalidJson();
      if (current === 0x5c) {
        this.index += 1;
        const escapeCode = this.text[this.index];
        if (escapeCode === "u") {
          const hexadecimal = this.text.slice(this.index + 1, this.index + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hexadecimal)) invalidJson();
          this.index += 5;
          continue;
        }
        if (escapeCode === undefined || !'"\\/bfnrt'.includes(escapeCode)) invalidJson();
      }
      this.index += 1;
    }
    invalidJson();
  }

  private consumeLiteral(literal: string): void {
    if (this.text.slice(this.index, this.index + literal.length) !== literal) invalidJson();
    this.index += literal.length;
  }

  private scanNumber(): void {
    const rest = this.text.slice(this.index);
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(rest);
    if (match === null) invalidJson();
    this.index += match[0].length;
  }

  private skipWhitespace(): void {
    while (
      this.text[this.index] === " " ||
      this.text[this.index] === "\n" ||
      this.text[this.index] === "\r" ||
      this.text[this.index] === "\t"
    ) {
      this.index += 1;
    }
  }
}

function decodeJson(
  bytes: Uint8Array,
  maximumBytes: number,
  limit:
    | "ingressBytes.content"
    | "ingressBytes.metadata"
    | "ingressBytes.snapshot"
    | "ingressBytes.snapshotV2",
): unknown {
  if (bytes.byteLength > maximumBytes) {
    throw new HomebrewInventoryProtocolError("limit-exceeded", { limit });
  }
  let text: string;
  try {
    text = decoder.decode(bytes);
  } catch {
    invalidJson();
  }
  new JsonPreflight(text).run();
  try {
    return JSON.parse(text) as unknown;
  } catch {
    invalidJson();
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
