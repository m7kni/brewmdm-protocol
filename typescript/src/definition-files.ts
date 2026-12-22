import { deviceAuthenticationLimitsV2 as auth } from "./device-authentication-v2-generated.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  type DefinitionFileReceiptV1,
  type DefinitionFileScopePageV1,
  type DefinitionFileScopeV1,
  type DefinitionFileV1,
  definitionFileReceiptSchemaIdV1,
  definitionFileScopePageSchemaIdV1,
  definitionFilesScopeKindV1,
  definitionFilesLimitsV1 as limits,
} from "./definition-files-generated.js";

// Require the actual end of each decoded string, with no trimming or normalisation.
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\s\S])/;
const nilUuid = "00000000-0000-0000-0000-000000000000";
const digestPattern = /^[0-9a-f]{64}(?![\s\S])/;
const rootPattern = /^\/(?:[A-Za-z0-9._ +-]+\/)+(?![\s\S])/;
const pathPattern = /^[A-Za-z0-9._ +-]+(?:\/[A-Za-z0-9._ +-]+)*(?![\s\S])/;

/** Decode one reading. It does not authorise the scope or show that the files are the reviewed ones. */
export function decodeDefinitionFileReceiptV1(raw: Uint8Array): DefinitionFileReceiptV1 {
  const row = exact(packet(raw, auth.authenticationIngressBytes), [
    "schemaId",
    "protocolVersion",
    "scopeId",
    "attemptId",
    "observedAt",
    "files",
  ]);
  const schemaId = definitionFileReceiptSchemaIdV1;
  const protocolVersion = header(row, schemaId);
  const files = list(row.files, limits.filesPerScope).map(definitionFile);
  ascending(files.map(({ path }) => path));
  return {
    schemaId,
    protocolVersion,
    scopeId: identifier(row.scopeId),
    attemptId: identifier(row.attemptId),
    observedAt: unsigned(row.observedAt, auth.maximumUnixSeconds),
    files,
  };
}

/** Decode one page of scopes. The reader must still check every location against its own fixed ones. */
export function decodeDefinitionFileScopePageV1(raw: Uint8Array): DefinitionFileScopePageV1 {
  const row = exact(packet(raw, limits.scopePageBytes), [
    "schemaId",
    "protocolVersion",
    "scopes",
    "nextAfter",
  ]);
  const schemaId = definitionFileScopePageSchemaIdV1;
  const protocolVersion = header(row, schemaId);
  const scopes = list(row.scopes, limits.scopesPerPage).map(definitionFileScope);
  ascending(scopes.map(({ itemId }) => itemId));
  if (new Set(scopes.map(({ scopeId }) => scopeId)).size !== scopes.length) {
    invalid("repeated scope");
  }
  const nextAfter = row.nextAfter === null ? null : identifier(row.nextAfter);
  const last = scopes.at(-1);
  if (nextAfter !== null && last !== undefined && nextAfter < last.itemId) {
    invalid("cursor before last item");
  }
  return { schemaId, protocolVersion, scopes, nextAfter };
}

function definitionFileScope(value: unknown): DefinitionFileScopeV1 {
  const row = exact(value, ["scopeId", "itemId", "attemptId", "kind", "root", "paths", "issuedAt"]);
  if (row.kind !== definitionFilesScopeKindV1) invalid("scope kind");
  const paths = list(row.paths, limits.filesPerScope).map(relativePath);
  if (paths.length === 0) invalid("empty scope");
  ascending(paths);
  return {
    scopeId: identifier(row.scopeId),
    itemId: identifier(row.itemId),
    attemptId: identifier(row.attemptId),
    kind: definitionFilesScopeKindV1,
    root: location(row.root, limits.rootAsciiBytes, rootPattern),
    paths,
    issuedAt: unsigned(row.issuedAt, auth.maximumUnixSeconds),
  };
}

function definitionFile(value: unknown): DefinitionFileV1 {
  const row = exact(value, ["path", "size", "sha256"]);
  const { sha256 } = row;
  if (typeof sha256 !== "string" || !digestPattern.test(sha256)) invalid("digest");
  return {
    path: relativePath(row.path),
    size: unsigned(row.size, limits.fileSizeBytes),
    sha256,
  };
}

function packet(raw: Uint8Array, maximumBytes: number): Record<string, unknown> {
  // Every numeric member is a canonical unsigned integer.
  return decodeStrictProtocolJSONObject(
    raw,
    maximumBytes,
    auth.nestingDepth,
    auth.aggregateJsonNodes,
    new Set(),
    true,
  );
}

function header(row: { schemaId: unknown; protocolVersion: unknown }, schemaId: string) {
  if (row.schemaId !== schemaId || row.protocolVersion !== limits.formatVersion) {
    invalid("schema or version");
  }
  return limits.formatVersion;
}

function identifier(value: unknown): string {
  if (typeof value !== "string" || value === nilUuid || !uuidPattern.test(value)) {
    invalid("identifier");
  }
  return value;
}

function relativePath(value: unknown): string {
  return location(value, limits.pathAsciiBytes, pathPattern);
}

function location(value: unknown, cap: number, pattern: RegExp): string {
  // After applying the ASCII grammar, code unit length is also byte length.
  if (
    typeof value !== "string" ||
    value.length > cap ||
    !pattern.test(value) ||
    value.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    invalid("location");
  }
  return value;
}

function unsigned(value: unknown, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > maximum) {
    invalid("unsigned integer");
  }
  return value;
}

function ascending(values: readonly string[]): void {
  // ASCII strings have the same order in code units and in bytes.
  let previous = "";
  for (const value of values) {
    if (value <= previous) invalid("order");
    previous = value;
  }
}

function list(value: unknown, maximum: number): unknown[] {
  if (!Array.isArray(value) || value.length > maximum) invalid("list");
  return value;
}

function exact<K extends string>(value: unknown, keys: readonly K[]): Record<K, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) invalid("object");
  if (
    Object.keys(value).length !== keys.length ||
    !keys.every((key) => Object.hasOwn(value, key))
  ) {
    invalid("object members");
  }
  return value as Record<K, unknown>;
}

function invalid(reason: string): never {
  throw new TypeError(`invalid definition file record: ${reason}`);
}
