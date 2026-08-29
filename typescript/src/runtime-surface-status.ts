import {
  runtimeSurfaceStatusLimitsV1,
  runtimeSurfaceStatusProtocolVersionV1,
  runtimeSurfaceStatusSchemaIdV1,
  type RuntimeSurfaceStatusV1,
  type RuntimeSurfaceStatusStateV1,
} from "./runtime-surface-status-generated.js";

export type {
  RuntimeSurfaceStatusV1,
  RuntimeSurfaceStatusStateV1,
} from "./runtime-surface-status-generated.js";
export {
  runtimeSurfaceStatusLimitsV1,
  runtimeSurfaceStatusProtocolVersionV1,
  runtimeSurfaceStatusSchemaIdV1,
} from "./runtime-surface-status-generated.js";

export class RuntimeSurfaceStatusProtocolError extends Error {
  constructor(readonly code: "invalid-transport" | "invalid-envelope") {
    super(code);
    this.name = "RuntimeSurfaceStatusProtocolError";
  }
}

const fields = ["schemaId", "protocolVersion", "state", "reportedAtUnixMilliseconds"] as const;
const states = new Set<RuntimeSurfaceStatusStateV1>(["startup-retrying", "surfaces-ready"]);

function fail(code: RuntimeSurfaceStatusProtocolError["code"]): never {
  throw new RuntimeSurfaceStatusProtocolError(code);
}

function exactObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function safeTimestamp(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= runtimeSurfaceStatusLimitsV1.maximumUnixMilliseconds
  );
}

export function validateRuntimeSurfaceStatusV1(value: unknown): value is RuntimeSurfaceStatusV1 {
  if (!exactObject(value)) return false;
  return (
    value.schemaId === runtimeSurfaceStatusSchemaIdV1 &&
    value.protocolVersion === runtimeSurfaceStatusProtocolVersionV1 &&
    typeof value.state === "string" &&
    states.has(value.state as RuntimeSurfaceStatusStateV1) &&
    safeTimestamp(value.reportedAtUnixMilliseconds)
  );
}

/**
 * Decode strict JSON bytes. The token preflight runs before JSON.parse so a
 * duplicate member cannot be erased by the parser.
 */
export function decodeRuntimeSurfaceStatusV1(bytes: Uint8Array): RuntimeSurfaceStatusV1 {
  if (bytes.byteLength > runtimeSurfaceStatusLimitsV1.maximumDocumentBytes) {
    fail("invalid-transport");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    new RuntimeSurfaceStatusJSONPreflight(text).run();
  } catch {
    fail("invalid-transport");
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    fail("invalid-transport");
  }
  if (!validateRuntimeSurfaceStatusV1(value)) fail("invalid-envelope");
  return value;
}

class RuntimeSurfaceStatusJSONPreflight {
  private index = 0;

  constructor(private readonly text: string) {}

  run(): void {
    this.space();
    this.value(false);
    this.space();
    if (this.index !== this.text.length) throw new Error("trailing json");
  }

  private value(canonicalUnsignedInteger: boolean): void {
    if (canonicalUnsignedInteger) {
      this.canonicalUnsignedInteger();
      return;
    }
    const current = this.text[this.index];
    if (current === "{") {
      this.object();
      return;
    }
    if (current === "[") {
      this.array();
      return;
    }
    if (current === '"') {
      this.string();
      return;
    }
    for (const literal of ["true", "false", "null"]) {
      if (this.text.startsWith(literal, this.index)) {
        this.index += literal.length;
        return;
      }
    }
    const number = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(
      this.text.slice(this.index),
    )?.[0];
    if (number === undefined) throw new Error("invalid json value");
    this.index += number.length;
  }

  private object(): void {
    this.index += 1;
    this.space();
    if (this.take("}")) return;
    const names = new Set<string>();
    for (;;) {
      const name = this.string();
      if (names.has(name)) throw new Error("duplicate key");
      names.add(name);
      this.space();
      if (!this.take(":")) throw new Error("invalid json object");
      this.space();
      this.value(name === "protocolVersion" || name === "reportedAtUnixMilliseconds");
      this.space();
      if (this.take("}")) return;
      if (!this.take(",")) throw new Error("invalid json object");
      this.space();
    }
  }

  private array(): void {
    this.index += 1;
    this.space();
    if (this.take("]")) return;
    for (;;) {
      this.value(false);
      this.space();
      if (this.take("]")) return;
      if (!this.take(",")) throw new Error("invalid json array");
      this.space();
    }
  }

  private canonicalUnsignedInteger(): void {
    const number = /^(?:0|[1-9][0-9]*)/.exec(this.text.slice(this.index))?.[0];
    if (number === undefined) throw new Error("non-canonical unsigned integer");
    this.index += number.length;
  }

  private string(): string {
    if (!this.take('"')) throw new Error("invalid json string");
    const start = this.index - 1;
    while (this.index < this.text.length) {
      const code = this.text.charCodeAt(this.index);
      if (code === 0x22) {
        this.index += 1;
        const value = JSON.parse(this.text.slice(start, this.index));
        if (typeof value !== "string") throw new Error("invalid json string");
        for (let offset = 0; offset < value.length; offset += 1) {
          const unit = value.charCodeAt(offset);
          if (unit >= 0xd800 && unit <= 0xdbff) {
            const low = value.charCodeAt(offset + 1);
            if (low < 0xdc00 || low > 0xdfff) throw new Error("invalid json string");
            offset += 1;
          } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            throw new Error("invalid json string");
          }
        }
        return value;
      }
      if (code <= 0x1f) throw new Error("invalid json string");
      if (code === 0x5c) {
        this.index += 1;
        if (this.index >= this.text.length) throw new Error("invalid json string");
        if (this.text[this.index] === "u") {
          if (!/^[0-9a-fA-F]{4}/.test(this.text.slice(this.index + 1))) {
            throw new Error("invalid unicode escape");
          }
          this.index += 5;
        } else {
          if (!'"\\/bfnrt'.includes(this.text[this.index] ?? "")) {
            throw new Error("invalid escape");
          }
          this.index += 1;
        }
      } else {
        this.index += 1;
      }
    }
    throw new Error("unterminated json string");
  }

  private space(): void {
    while (
      this.text[this.index] === " " ||
      this.text[this.index] === "\t" ||
      this.text[this.index] === "\r" ||
      this.text[this.index] === "\n"
    )
      this.index += 1;
  }

  private take(value: string): boolean {
    if (!this.text.startsWith(value, this.index)) return false;
    this.index += value.length;
    return true;
  }
}
