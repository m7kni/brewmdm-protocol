import { endpointUpdateLimitsV1 } from "./endpoint-update-generated.js";

export function preflightEndpointUpdateJSONV1(
  text: string,
  canonicalUnsignedIntegerFields: ReadonlySet<string> = new Set(),
): void {
  new EndpointUpdateJSONPreflight(text, canonicalUnsignedIntegerFields).run();
}

/** Reject oversized structures and duplicate decoded member names before JSON.parse. */
class EndpointUpdateJSONPreflight {
  private index = 0;
  private nodes = 0;

  constructor(
    private readonly text: string,
    private readonly canonicalUnsignedIntegerFields: ReadonlySet<string>,
  ) {}

  run(): void {
    this.space();
    this.value(0);
    this.space();
    if (this.index !== this.text.length) throw new Error("invalid json");
  }

  private value(containerDepth: number, canonicalUnsignedInteger = false): void {
    this.nodes += 1;
    if (this.nodes > endpointUpdateLimitsV1.aggregateJsonNodes)
      throw new Error("aggregate json node limit exceeded");
    if (canonicalUnsignedInteger) {
      this.canonicalUnsignedInteger();
      return;
    }

    const current = this.text[this.index];
    if (current === "{") {
      this.object(containerDepth);
      return;
    }
    if (current === "[") {
      this.array(containerDepth);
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
    if (number === undefined) throw new Error("invalid json");
    this.index += number.length;
  }

  private object(parentDepth: number): void {
    const depth = parentDepth + 1;
    if (depth > endpointUpdateLimitsV1.nestingDepth)
      throw new Error("json nesting depth limit exceeded");
    this.index += 1;
    this.space();
    if (this.take("}")) return;
    const names = new Set<string>();
    for (;;) {
      const name = this.string();
      if (names.has(name)) throw new Error("duplicate key");
      names.add(name);
      this.space();
      if (!this.take(":")) throw new Error("invalid json");
      this.space();
      this.value(depth, this.canonicalUnsignedIntegerFields.has(name));
      this.space();
      if (this.take("}")) return;
      if (!this.take(",")) throw new Error("invalid json");
      this.space();
    }
  }

  private array(parentDepth: number): void {
    const depth = parentDepth + 1;
    if (depth > endpointUpdateLimitsV1.nestingDepth)
      throw new Error("json nesting depth limit exceeded");
    this.index += 1;
    this.space();
    if (this.take("]")) return;
    for (;;) {
      this.value(depth);
      this.space();
      if (this.take("]")) return;
      if (!this.take(",")) throw new Error("invalid json");
      this.space();
    }
  }

  private canonicalUnsignedInteger(): void {
    const number = /^(?:0|[1-9][0-9]*)/.exec(this.text.slice(this.index))?.[0];
    if (number === undefined) throw new Error("non-canonical unsigned integer");
    this.index += number.length;
  }

  private string(): string {
    if (!this.take('"')) throw new Error("invalid json");
    const start = this.index - 1;
    while (this.index < this.text.length) {
      const code = this.text.charCodeAt(this.index);
      if (code === 0x22) {
        this.index += 1;
        const decoded = JSON.parse(this.text.slice(start, this.index));
        if (typeof decoded !== "string") throw new Error("invalid json");
        return decoded;
      }
      if (code <= 0x1f) throw new Error("invalid json");
      if (code === 0x5c) {
        this.index += 1;
        const escaped = this.text[this.index];
        if (escaped === "u") {
          if (!/^[0-9a-fA-F]{4}$/.test(this.text.slice(this.index + 1, this.index + 5)))
            throw new Error("invalid json");
          this.index += 5;
          continue;
        }
        if (escaped === undefined || !'"\\\\/bfnrt'.includes(escaped))
          throw new Error("invalid json");
      }
      this.index += 1;
    }
    throw new Error("invalid json");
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
