export type StrictJsonPreflightErrorCode = "invalid-json" | "duplicate-key" | "limit-exceeded";
export type StrictJsonPreflightLimit = "maximumBytes" | "nestingDepth" | "aggregateJsonNodes";

export interface StrictJsonPreflightOptions {
  readonly maximumBytes?: number | undefined;
  readonly nestingDepth?: number | undefined;
  readonly aggregateJsonNodes?: number | undefined;
  readonly canonicalUnsignedIntegerFields?: ReadonlySet<string> | undefined;
  readonly canonicalUnsignedIntegersEverywhere?: boolean | undefined;
  readonly plainMemberNames?: boolean | undefined;
  readonly rejectUnpairedSurrogates?: boolean | undefined;
}

export class StrictJsonPreflightError extends Error {
  readonly code: StrictJsonPreflightErrorCode;
  declare readonly limit?: StrictJsonPreflightLimit;

  constructor(code: StrictJsonPreflightErrorCode, limit?: StrictJsonPreflightLimit) {
    const suffix = limit === undefined ? "" : ` (${limit})`;
    super(`${code}${suffix}`);
    this.name = "StrictJsonPreflightError";
    this.code = code;
    if (limit !== undefined) this.limit = limit;
  }
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const emptyFieldSet: ReadonlySet<string> = new Set();

function fail(code: StrictJsonPreflightErrorCode, limit?: StrictJsonPreflightLimit): never {
  throw new StrictJsonPreflightError(code, limit);
}

/** Return whether every UTF-16 code unit in `value` forms a Unicode scalar value. */
export function isScalarString(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      if (index + 1 >= value.length) return false;
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** Scan JSON text for duplicate keys, structural bounds, and token-level constraints before `JSON.parse`. */
export function preflightStrictJSON(text: string, options: StrictJsonPreflightOptions = {}): void {
  new StrictJsonPreflight(text, options).run();
}

/** Decode UTF-8 bytes with `preflightStrictJSON` before `JSON.parse`. */
export function decodeStrictJSONValue(
  bytes: Uint8Array,
  options: StrictJsonPreflightOptions = {},
): unknown {
  if (options.maximumBytes !== undefined && bytes.byteLength > options.maximumBytes) {
    fail("limit-exceeded", "maximumBytes");
  }
  let text: string;
  try {
    text = utf8Decoder.decode(bytes);
  } catch {
    fail("invalid-json");
  }
  preflightStrictJSON(text, options);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    fail("invalid-json");
  }
}

class StrictJsonPreflight {
  private index = 0;
  private aggregateNodes = 0;
  private readonly maximumDepth: number | undefined;
  private readonly maximumNodes: number | undefined;
  private readonly canonicalUnsignedIntegerFields: ReadonlySet<string>;
  private readonly canonicalUnsignedIntegersEverywhere: boolean;
  private readonly plainMemberNames: boolean;
  private readonly rejectUnpairedSurrogates: boolean;

  constructor(
    private readonly text: string,
    options: StrictJsonPreflightOptions,
  ) {
    this.maximumDepth = options.nestingDepth;
    this.maximumNodes = options.aggregateJsonNodes;
    this.canonicalUnsignedIntegerFields = options.canonicalUnsignedIntegerFields ?? emptyFieldSet;
    this.canonicalUnsignedIntegersEverywhere = options.canonicalUnsignedIntegersEverywhere ?? false;
    this.plainMemberNames = options.plainMemberNames ?? false;
    this.rejectUnpairedSurrogates = options.rejectUnpairedSurrogates ?? true;
  }

  run(): void {
    this.space();
    this.value(0);
    this.space();
    if (this.index !== this.text.length) fail("invalid-json");
  }

  private value(containerDepth: number, canonicalUnsignedInteger = false): void {
    if (this.maximumNodes !== undefined && this.aggregateNodes >= this.maximumNodes) {
      fail("limit-exceeded", "aggregateJsonNodes");
    }
    this.aggregateNodes += 1;
    const current = this.text[this.index];
    if (
      canonicalUnsignedInteger ||
      (this.canonicalUnsignedIntegersEverywhere &&
        (current === "-" || (current !== undefined && current >= "0" && current <= "9")))
    ) {
      const match = /^(?:0|[1-9][0-9]*)/.exec(this.text.slice(this.index));
      if (match === null) fail("invalid-json");
      this.index += match[0].length;
      return;
    }
    if (current === "{") {
      const nextDepth = containerDepth + 1;
      if (this.maximumDepth !== undefined && nextDepth > this.maximumDepth) {
        fail("limit-exceeded", "nestingDepth");
      }
      this.object(nextDepth);
      return;
    }
    if (current === "[") {
      const nextDepth = containerDepth + 1;
      if (this.maximumDepth !== undefined && nextDepth > this.maximumDepth) {
        fail("limit-exceeded", "nestingDepth");
      }
      this.array(nextDepth);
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
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(
      this.text.slice(this.index),
    );
    if (match === null) fail("invalid-json");
    this.index += match[0].length;
  }

  private object(containerDepth: number): void {
    this.index += 1;
    this.space();
    const keys = new Set<string>();
    if (this.take("}")) return;
    for (;;) {
      const start = this.index;
      const key = this.string();
      if (this.plainMemberNames && this.text.slice(start, this.index).includes("\\")) {
        fail("invalid-json");
      }
      if (keys.has(key)) fail("duplicate-key");
      keys.add(key);
      this.space();
      if (!this.take(":")) fail("invalid-json");
      this.space();
      this.value(containerDepth, this.canonicalUnsignedIntegerFields.has(key));
      this.space();
      if (this.take("}")) return;
      if (!this.take(",")) fail("invalid-json");
      this.space();
    }
  }

  private array(containerDepth: number): void {
    this.index += 1;
    this.space();
    if (this.take("]")) return;
    for (;;) {
      this.value(containerDepth);
      this.space();
      if (this.take("]")) return;
      if (!this.take(",")) fail("invalid-json");
      this.space();
    }
  }

  private string(): string {
    if (!this.take('"')) fail("invalid-json");
    const start = this.index - 1;
    while (this.index < this.text.length) {
      const code = this.text.charCodeAt(this.index);
      if (code === 0x22) {
        this.index += 1;
        let decoded: string;
        try {
          decoded = JSON.parse(this.text.slice(start, this.index)) as string;
        } catch {
          fail("invalid-json");
        }
        if (typeof decoded !== "string") fail("invalid-json");
        if (this.rejectUnpairedSurrogates && !isScalarString(decoded)) {
          fail("invalid-json");
        }
        return decoded;
      }
      if (code <= 0x1f) fail("invalid-json");
      if (code === 0x5c) {
        this.index += 1;
        const escaped = this.text[this.index];
        if (escaped === "u") {
          if (!/^[0-9a-fA-F]{4}$/.test(this.text.slice(this.index + 1, this.index + 5))) {
            fail("invalid-json");
          }
          this.index += 5;
          continue;
        }
        if (escaped === undefined || !'"\\/bfnrt'.includes(escaped)) fail("invalid-json");
      }
      this.index += 1;
    }
    fail("invalid-json");
  }

  private take(value: string): boolean {
    if (this.text[this.index] !== value) return false;
    this.index += 1;
    return true;
  }

  private space(): void {
    while (" \n\r\t".includes(this.text[this.index] ?? "x")) this.index += 1;
  }
}
