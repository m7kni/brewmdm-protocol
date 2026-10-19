import {
  type PackageVersionComparisonV1,
  type PackageVersionReasonV1,
  packageVersionOrderLimitsV1,
} from "./package-version-order-generated.js";

function incomparable(reason: PackageVersionReasonV1): PackageVersionComparisonV1 {
  return { relation: "incomparable", reason };
}

// Decimal magnitude is unbounded within the text budget. Never parse core digits as numbers.
function significant(digits: string): string {
  return digits.replace(/^0+/, "") || "0";
}

function decimalOrder(left: string, right: string): -1 | 0 | 1 {
  if (left.length !== right.length) return left.length < right.length ? -1 : 1;
  return left === right ? 0 : left < right ? -1 : 1;
}

// Validate the entire input for priority, counting bytes without allocating an encoded copy.
function validUtf8Length(text: string): number {
  if (text.length === 0) return -1;
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit <= 0x1f || (unit >= 0x7f && unit <= 0x9f)) return -1;
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(++i);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return -1;
      bytes += 4;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return -1;
    } else {
      bytes += unit <= 0x7f ? 1 : unit <= 0x7ff ? 2 : 3;
    }
  }
  return bytes;
}

/** Pure comparison only: does not normalize caller data or establish package identity/admission. */
export function comparePackageVersionsV1(
  kind: string,
  left: string,
  right: string,
): PackageVersionComparisonV1 {
  if (kind !== "formula" && kind !== "cask") return incomparable("unknown-kind");
  // A repairing UTF-16-to-UTF-8 conversion would hide lone surrogates.
  const leftBytes = validUtf8Length(left);
  const rightBytes = validUtf8Length(right);
  if (leftBytes < 0 || rightBytes < 0) return incomparable("invalid-text");
  const limit = packageVersionOrderLimitsV1.comparisonTextUtf8Bytes;
  if (leftBytes > limit || rightBytes > limit) {
    return incomparable("version-too-long");
  }
  const floating = (text: string) =>
    text === "latest" || text === "HEAD" || text.startsWith("HEAD-");
  if (floating(left) || floating(right)) return incomparable("floating-version");
  const grammar =
    kind === "formula" ? /^[0-9]+(?:\.[0-9]+)*(?:_[0-9]+)?$/ : /^[0-9]+(?:\.[0-9]+)*$/;
  if (!grammar.test(left) || !grammar.test(right)) return incomparable("unsupported-syntax");
  const parse = (text: string) => {
    const [core = "", revision = "0"] = text.split("_");
    return { core: core.split(".").map(significant), revision: significant(revision) };
  };
  const a = parse(left);
  const b = parse(right);
  const maximum = String(packageVersionOrderLimitsV1.maximumFormulaRevision);
  if (decimalOrder(a.revision, maximum) > 0 || decimalOrder(b.revision, maximum) > 0) {
    return incomparable("revision-out-of-range");
  }
  for (let i = 0; i < Math.max(a.core.length, b.core.length); i++) {
    const order = decimalOrder(a.core[i] ?? "0", b.core[i] ?? "0");
    if (order !== 0) return { relation: order < 0 ? "less" : "greater", reason: "" };
  }
  const order = decimalOrder(a.revision, b.revision);
  return { relation: order === 0 ? "equal" : order < 0 ? "less" : "greater", reason: "" };
}

/** Reject malformed UTF-8 rather than replacing bytes; preserve a valid leading BOM as text. */
export function comparePackageVersionBytesV1(
  kind: string,
  left: Uint8Array,
  right: Uint8Array,
): PackageVersionComparisonV1 {
  if (kind !== "formula" && kind !== "cask") return incomparable("unknown-kind");
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  try {
    return comparePackageVersionsV1(kind, decoder.decode(left), decoder.decode(right));
  } catch {
    return incomparable("invalid-text");
  }
}
