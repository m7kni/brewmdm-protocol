import type { HomebrewInventoryProtocolLimit } from "./errors.js";
import { HomebrewInventoryProtocolError } from "./errors.js";
import type {
  HomebrewInventoryCaskV1,
  HomebrewInventoryContentV1,
  HomebrewInventoryFormulaV1,
  HomebrewInventoryMetadataV1,
  HomebrewInventorySnapshotV1,
} from "./generated.js";
import { homebrewInventoryHashRevision, homebrewInventoryProtocolLimits } from "./generated.js";

type JsonValue = null | boolean | string | readonly JsonValue[] | JsonObject;
type JsonObject = { readonly [key: string]: JsonValue };

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

const textEncoder = new TextEncoder();

function failSchema(
  path: readonly (string | number)[],
  limit?: HomebrewInventoryProtocolLimit,
): never {
  throw new HomebrewInventoryProtocolError(
    limit === undefined ? "invalid-content" : "limit-exceeded",
    {
      path,
      ...(limit === undefined ? {} : { limit }),
    },
  );
}

function failSemantic(
  path: readonly (string | number)[],
  limit?: HomebrewInventoryProtocolLimit,
): never {
  throw new HomebrewInventoryProtocolError(
    limit === undefined ? "invalid-content" : "limit-exceeded",
    {
      path,
      ...(limit === undefined ? {} : { limit }),
    },
  );
}

function isScalarText(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit <= 0x1f || (codeUnit >= 0x7f && codeUnit <= 0x9f)) return false;
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function isText(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    isScalarText(value) &&
    textEncoder.encode(value).length <= homebrewInventoryProtocolLimits.stringUtf8Bytes
  );
}

function assertText(value: unknown, path: readonly (string | number)[]): asserts value is string {
  if (typeof value !== "string" || value.length === 0 || !isScalarText(value)) failSchema(path);
  if (textEncoder.encode(value).length > homebrewInventoryProtocolLimits.stringUtf8Bytes) {
    failSchema(path, "stringUtf8Bytes");
  }
}

function validateIdentity<Kind extends "formula" | "cask">(
  value: unknown,
  kind: Kind,
  path: readonly (string | number)[],
): asserts value is { readonly kind: Kind; readonly tap: string | null; readonly token: string } {
  if (!isObject(value) || !hasKeys(value, ["kind", "tap", "token"])) failSchema(path);
  if (value.kind !== kind) failSchema([...path, "kind"]);
  if (value.tap !== null) {
    assertText(value.tap, [...path, "tap"]);
    const components = value.tap.split("/");
    if (components.length !== 2 || !components.every(Boolean)) failSchema([...path, "tap"]);
  }
  assertText(value.token, [...path, "token"]);
  if (value.token.includes("/")) failSchema([...path, "token"]);
}

function validateFormula(
  value: unknown,
  path: readonly (string | number)[],
): asserts value is HomebrewInventoryFormulaV1 {
  if (
    !isObject(value) ||
    !hasKeys(value, [
      "identity",
      "installed",
      "linkedVersion",
      "kegOnly",
      "pinned",
      "outdated",
      "license",
      "licenseTruncated",
    ])
  ) {
    failSchema(path);
  }
  validateIdentity(value.identity, "formula", [...path, "identity"]);
  if (!Array.isArray(value.installed) || value.installed.length === 0) {
    failSchema([...path, "installed"]);
  }
  for (let index = 0; index < value.installed.length; index += 1) {
    const installed = value.installed[index];
    const installedPath = [...path, "installed", index];
    if (!isObject(installed) || !hasKeys(installed, ["version", "installedOnRequest"])) {
      failSchema(installedPath);
    }
    assertText(installed.version, [...installedPath, "version"]);
    if (typeof installed.installedOnRequest !== "boolean") {
      failSchema([...installedPath, "installedOnRequest"]);
    }
  }
  if (value.linkedVersion !== null) assertText(value.linkedVersion, [...path, "linkedVersion"]);
  if (typeof value.kegOnly !== "boolean") failSchema([...path, "kegOnly"]);
  if (typeof value.pinned !== "boolean") failSchema([...path, "pinned"]);
  if (typeof value.outdated !== "boolean") failSchema([...path, "outdated"]);
  if (typeof value.licenseTruncated !== "boolean") failSchema([...path, "licenseTruncated"]);
  if (value.licenseTruncated && value.license !== null) failSchema([...path, "licenseTruncated"]);
  if (value.license !== null) {
    if (typeof value.license !== "string" || !isScalarText(value.license)) {
      failSchema([...path, "license"]);
    }
    if (
      textEncoder.encode(value.license).length >
      homebrewInventoryProtocolLimits.licenseExpressionUtf8Bytes
    ) {
      failSchema([...path, "license"], "licenseExpressionUtf8Bytes");
    }
  }
}

function validateCask(
  value: unknown,
  path: readonly (string | number)[],
): asserts value is HomebrewInventoryCaskV1 {
  if (
    !isObject(value) ||
    !hasKeys(value, [
      "identity",
      "installedVersion",
      "pinned",
      "pinnedVersion",
      "autoUpdates",
      "outdated",
    ])
  ) {
    failSchema(path);
  }
  validateIdentity(value.identity, "cask", [...path, "identity"]);
  assertText(value.installedVersion, [...path, "installedVersion"]);
  if (typeof value.pinned !== "boolean") failSchema([...path, "pinned"]);
  if (value.pinnedVersion !== null) assertText(value.pinnedVersion, [...path, "pinnedVersion"]);
  if (value.autoUpdates !== null && typeof value.autoUpdates !== "boolean") {
    failSchema([...path, "autoUpdates"]);
  }
  if (typeof value.outdated !== "boolean") failSchema([...path, "outdated"]);
}

function compareUtf8(left: string, right: string): number {
  const leftBytes = textEncoder.encode(left);
  const rightBytes = textEncoder.encode(right);
  const shared = Math.min(leftBytes.length, rightBytes.length);
  for (let index = 0; index < shared; index += 1) {
    const order = (leftBytes[index] ?? 0) - (rightBytes[index] ?? 0);
    if (order !== 0) return order;
  }
  return leftBytes.length - rightBytes.length;
}

function compareIdentity(
  left: { readonly tap: string | null; readonly token: string },
  right: { readonly tap: string | null; readonly token: string },
): number {
  if (left.tap === null && right.tap !== null) return -1;
  if (left.tap !== null && right.tap === null) return 1;
  if (left.tap !== null && right.tap !== null) {
    const tapOrder = compareUtf8(left.tap, right.tap);
    if (tapOrder !== 0) return tapOrder;
  }
  return compareUtf8(left.token, right.token);
}

/** Validates an already-parsed value. This is not a wire-ingress API. */
export function parseHomebrewInventoryContentV1(input: unknown): HomebrewInventoryContentV1 {
  if (!isObject(input) || !hasKeys(input, ["hashRevision", "sourceFormat", "formulae", "casks"])) {
    failSchema([]);
  }
  if (input.hashRevision !== homebrewInventoryHashRevision) {
    failSchema(["hashRevision"]);
  }
  if (input.sourceFormat !== "homebrew-info-json-v2") failSchema(["sourceFormat"]);
  if (!Array.isArray(input.formulae)) failSchema(["formulae"]);
  if (!Array.isArray(input.casks)) failSchema(["casks"]);
  if (input.formulae.length + input.casks.length > homebrewInventoryProtocolLimits.packageRecords) {
    failSchema([], "packageRecords");
  }
  let installedRecords = 0;
  for (let index = 0; index < input.formulae.length; index += 1) {
    const formula = input.formulae[index];
    if (!isObject(formula) || !Array.isArray(formula.installed)) continue;
    if (formula.installed.length > homebrewInventoryProtocolLimits.installedVersionsPerFormula) {
      failSchema(["formulae", index, "installed"], "installedVersionsPerFormula");
    }
    installedRecords += formula.installed.length;
    if (installedRecords > homebrewInventoryProtocolLimits.installedVersionRecords) {
      failSemantic(["formulae", index, "installed"], "installedVersionRecords");
    }
  }
  for (let index = 0; index < input.formulae.length; index += 1) {
    validateFormula(input.formulae[index], ["formulae", index]);
    const formula = input.formulae[index];
    const previous = input.formulae[index - 1];
    if (previous !== undefined && compareIdentity(previous.identity, formula.identity) >= 0) {
      failSemantic(["formulae", index, "identity"]);
    }
    for (let versionIndex = 1; versionIndex < formula.installed.length; versionIndex += 1) {
      const previousVersion = formula.installed[versionIndex - 1];
      const version = formula.installed[versionIndex];
      if (
        previousVersion !== undefined &&
        version !== undefined &&
        compareUtf8(previousVersion.version, version.version) >= 0
      ) {
        failSemantic(["formulae", index, "installed", versionIndex, "version"]);
      }
    }
    if (
      formula.linkedVersion !== null &&
      !formula.installed.some(
        ({ version }: { readonly version: string }) => version === formula.linkedVersion,
      )
    ) {
      failSemantic(["formulae", index, "linkedVersion"]);
    }
  }
  for (let index = 0; index < input.casks.length; index += 1) {
    validateCask(input.casks[index], ["casks", index]);
    const cask = input.casks[index];
    const previous = input.casks[index - 1];
    if (previous !== undefined && compareIdentity(previous.identity, cask.identity) >= 0) {
      failSemantic(["casks", index, "identity"]);
    }
    if (
      (cask.pinned && cask.pinnedVersion === null) ||
      (!cask.pinned && cask.pinnedVersion !== null)
    ) {
      failSemantic(["casks", index, "pinnedVersion"]);
    }
  }
  return input as unknown as HomebrewInventoryContentV1;
}

function writeCanonicalJson(value: JsonValue): string {
  let byteCount = 0;
  const fragments: string[] = [];
  const append = (fragment: string) => {
    byteCount += textEncoder.encode(fragment).length;
    if (byteCount > homebrewInventoryProtocolLimits.canonicalContentBytes) {
      throw new HomebrewInventoryProtocolError("limit-exceeded", {
        limit: "canonicalContentBytes",
      });
    }
    fragments.push(fragment);
  };
  const write = (current: JsonValue): void => {
    if (current === null) {
      append("null");
      return;
    }
    if (typeof current === "boolean") {
      append(current ? "true" : "false");
      return;
    }
    if (typeof current === "string") {
      append(JSON.stringify(current));
      return;
    }
    if (Array.isArray(current)) {
      append("[");
      current.forEach((child, index) => {
        if (index > 0) append(",");
        write(child);
      });
      append("]");
      return;
    }
    append("{");
    Object.entries(current as JsonObject)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .forEach(([key, child], index) => {
        if (index > 0) append(",");
        append(JSON.stringify(key));
        append(":");
        write(child);
      });
    append("}");
  };
  write(value);
  return fragments.join("");
}

export function canonicalizeHomebrewInventoryContentV1(input: unknown): string {
  return writeCanonicalJson(parseHomebrewInventoryContentV1(input) as unknown as JsonObject);
}

export async function hashHomebrewInventoryContentV1(input: unknown): Promise<string> {
  const canonical = canonicalizeHomebrewInventoryContentV1(input);
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  const bytes = new Uint8Array(digest);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function isCanonicalTimestamp(value: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z$/.exec(value);
  if (match === null) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day >= 1 && day <= (days[month - 1] ?? 0);
}

function isVersionToken(value: unknown): value is string {
  return isText(value) && !/[\p{White_Space}\p{Cc}]/u.test(value);
}

function assertVersionToken(
  value: unknown,
  path: readonly (string | number)[],
): asserts value is string {
  assertText(value, path);
  if (!isVersionToken(value)) failSchema(path);
}

/** Validates an already-parsed value. This is not a wire-ingress API. */
export function parseHomebrewInventoryMetadataV1(input: unknown): HomebrewInventoryMetadataV1 {
  if (!isObject(input) || !hasKeys(input, ["collectedAt", "agentVersion", "sourceVersions"])) {
    failSchema([]);
  }
  if (typeof input.collectedAt !== "string" || !isCanonicalTimestamp(input.collectedAt)) {
    failSchema(["collectedAt"]);
  }
  assertText(input.agentVersion, ["agentVersion"]);
  if (
    !isObject(input.sourceVersions) ||
    !hasKeys(input.sourceVersions, ["homebrewVersion", "workbrewVersion"])
  ) {
    failSchema(["sourceVersions"]);
  }
  assertVersionToken(input.sourceVersions.homebrewVersion, ["sourceVersions", "homebrewVersion"]);
  if (
    input.sourceVersions.workbrewVersion !== null &&
    typeof input.sourceVersions.workbrewVersion !== "string"
  ) {
    failSchema(["sourceVersions", "workbrewVersion"]);
  }
  if (input.sourceVersions.workbrewVersion !== null) {
    assertVersionToken(input.sourceVersions.workbrewVersion, ["sourceVersions", "workbrewVersion"]);
  }
  return input as HomebrewInventoryMetadataV1;
}

/** Validates an already-parsed value. This is not a wire-ingress API and does not verify its digest. */
export function parseHomebrewInventorySnapshotV1(input: unknown): HomebrewInventorySnapshotV1 {
  if (
    !isObject(input) ||
    !hasKeys(input, ["collectedAt", "agentVersion", "sourceVersions", "content", "contentHash"])
  ) {
    failSchema([]);
  }
  const metadata = parseHomebrewInventoryMetadataV1({
    collectedAt: input.collectedAt,
    agentVersion: input.agentVersion,
    sourceVersions: input.sourceVersions,
  });
  const content = parseHomebrewInventoryContentV1(input.content);
  if (
    typeof input.contentHash !== "string" ||
    !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(input.contentHash)
  ) {
    failSchema(["contentHash"]);
  }
  return { ...metadata, content, contentHash: input.contentHash };
}

function deepFreezeCopy<T>(value: T): T {
  if (Array.isArray(value)) {
    return Object.freeze(value.map((child) => deepFreezeCopy(child))) as T;
  }
  if (isObject(value)) {
    return Object.freeze(
      Object.fromEntries(Object.entries(value).map(([key, child]) => [key, deepFreezeCopy(child)])),
    ) as T;
  }
  return value;
}

export async function createHomebrewInventorySnapshotV1(
  metadataInput: unknown,
  contentInput: unknown,
): Promise<HomebrewInventorySnapshotV1> {
  const metadata = parseHomebrewInventoryMetadataV1(metadataInput);
  const content = parseHomebrewInventoryContentV1(contentInput);
  return deepFreezeCopy({
    ...metadata,
    content,
    contentHash: await hashHomebrewInventoryContentV1(content),
  });
}

export async function verifyHomebrewInventorySnapshotV1(
  input: unknown,
): Promise<HomebrewInventorySnapshotV1> {
  const snapshot = parseHomebrewInventorySnapshotV1(input);
  if ((await hashHomebrewInventoryContentV1(snapshot.content)) !== snapshot.contentHash) {
    throw new HomebrewInventoryProtocolError("digest-mismatch", { path: ["contentHash"] });
  }
  return deepFreezeCopy(snapshot);
}
