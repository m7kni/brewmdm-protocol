import type {
  HomebrewInventoryContentV2,
  HomebrewInventoryCatalogueMetadataEntryV2,
  HomebrewInventoryIdentityV1,
  HomebrewInventoryMetadataV1,
  HomebrewInventoryOutdatedRecordV2,
  HomebrewInventorySnapshotV2,
} from "./generated.js";
import { catalogueLimitsV1 } from "./catalogue-generated.js";
import {
  homebrewInventoryHashRevisionV2,
  homebrewInventoryOutdatedSourceFormatV2,
  homebrewInventoryProtocolLimits,
} from "./generated.js";
import { HomebrewInventoryProtocolError } from "./errors.js";
import {
  canonicalizeHomebrewInventoryContentV1,
  parseHomebrewInventoryContentV1,
  parseHomebrewInventoryMetadataV1,
} from "./reference.js";

function fail(path: readonly (string | number)[] = []): never {
  throw new HomebrewInventoryProtocolError("invalid-content", { path });
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const sorted = [...expected].sort();
  return actual.length === sorted.length && actual.every((key, index) => key === sorted[index]);
}

function scalarText(value: unknown, path: readonly (string | number)[]): asserts value is string {
  if (typeof value !== "string" || value.length === 0) fail(path);
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit <= 0x1f || (unit >= 0x7f && unit <= 0x9f)) fail(path);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) fail(path);
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) fail(path);
  }
  if (new TextEncoder().encode(value).length > homebrewInventoryProtocolLimits.stringUtf8Bytes) {
    throw new HomebrewInventoryProtocolError("limit-exceeded", {
      path,
      limit: "stringUtf8Bytes",
    });
  }
}

function compareText(left: string, right: string): number {
  const encoder = new TextEncoder();
  const leftBytes = encoder.encode(left);
  const rightBytes = encoder.encode(right);
  const sharedLength = Math.min(leftBytes.length, rightBytes.length);
  for (let index = 0; index < sharedLength; index += 1) {
    const leftByte = leftBytes[index] ?? 0;
    const rightByte = rightBytes[index] ?? 0;
    if (leftByte !== rightByte) return leftByte < rightByte ? -1 : 1;
  }
  return leftBytes.length < rightBytes.length ? -1 : leftBytes.length > rightBytes.length ? 1 : 0;
}

function compareIdentity(
  left: HomebrewInventoryIdentityV1,
  right: HomebrewInventoryIdentityV1,
  compare = compareText,
) {
  if (left.tap === null && right.tap !== null) return -1;
  if (left.tap !== null && right.tap === null) return 1;
  if (left.tap !== null && right.tap !== null) {
    const tap = compare(left.tap, right.tap);
    if (tap !== 0) return tap;
  }
  return compare(left.token, right.token);
}

function compareMatchingText(left: string, right: string): number {
  if (left === right) return 0;
  // UTF-8 encoding alone can conflate distinct strings containing lone surrogates.
  return compareText(left, right) || (left < right ? -1 : 1);
}

function parseRecord(
  input: unknown,
  kind: "formula" | "cask",
  path: readonly (string | number)[],
): HomebrewInventoryOutdatedRecordV2 {
  if (
    !object(input) ||
    !exactKeys(input, [
      "identity",
      "installedVersions",
      "currentVersion",
      "pinned",
      "pinnedVersion",
    ])
  ) {
    fail(path);
  }
  if (!object(input.identity) || !exactKeys(input.identity, ["kind", "tap", "token"]))
    fail([...path, "identity"]);
  if (input.identity.kind !== kind) fail([...path, "identity", "kind"]);
  if (input.identity.tap !== null) {
    scalarText(input.identity.tap, [...path, "identity", "tap"]);
    const pieces = input.identity.tap.split("/");
    if (pieces.length !== 2 || pieces.some((piece) => piece.length === 0))
      fail([...path, "identity", "tap"]);
  }
  scalarText(input.identity.token, [...path, "identity", "token"]);
  if (input.identity.token.includes("/")) fail([...path, "identity", "token"]);
  const installedVersions = input.installedVersions;
  if (!Array.isArray(installedVersions) || installedVersions.length === 0) {
    fail([...path, "installedVersions"]);
  }
  installedVersions.forEach((version, index) => {
    scalarText(version, [...path, "installedVersions", index]);
    const previous = installedVersions[index - 1];
    if (typeof previous === "string" && compareText(previous, version) >= 0) {
      fail([...path, "installedVersions", index]);
    }
  });
  scalarText(input.currentVersion, [...path, "currentVersion"]);
  if (typeof input.pinned !== "boolean") fail([...path, "pinned"]);
  if (input.pinnedVersion !== null) scalarText(input.pinnedVersion, [...path, "pinnedVersion"]);
  if (input.pinned !== (input.pinnedVersion !== null)) fail([...path, "pinnedVersion"]);
  return input as unknown as HomebrewInventoryOutdatedRecordV2;
}

function parseRecords(
  input: unknown,
  kind: "formula" | "cask",
  path: readonly (string | number)[],
): readonly HomebrewInventoryOutdatedRecordV2[] {
  if (!Array.isArray(input)) fail(path);
  const records = input.map((record, index) => parseRecord(record, kind, [...path, index]));
  records.forEach((record, index) => {
    const previous = records[index - 1];
    if (previous !== undefined && compareIdentity(previous.identity, record.identity) >= 0) {
      fail([...path, index, "identity"]);
    }
  });
  return records;
}

/**
 * Whether a well-formed tag names a bottle that the platform and architecture can pour. A macOS
 * release name is not checked against a list, so a new release needs no protocol change.
 */
function catalogueBottleTagFits(tag: string, platform: string, architecture: string): boolean {
  if (tag === "all") return true;
  if (platform === "linux") return tag === `${architecture}_linux`;
  return architecture === "arm64" && tag.startsWith("arm64_") && tag !== "arm64_linux";
}

function parseCatalogueMetadata(
  input: unknown,
): readonly HomebrewInventoryCatalogueMetadataEntryV2[] {
  if (!Array.isArray(input) || input.length > homebrewInventoryProtocolLimits.packageRecords)
    fail(["catalogueMetadata"]);
  let previous = "";
  return input.map((value, index) => {
    if (
      !object(value) ||
      !exactKeys(value, [
        "kind",
        "identity",
        "displayName",
        "description",
        "homepage",
        "availableVersion",
        "availability",
      ])
    )
      fail(["catalogueMetadata", index]);
    if (
      (value.kind !== "formula" && value.kind !== "cask") ||
      typeof value.identity !== "string" ||
      !/^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}\/[a-z0-9][a-z0-9+@._-]{0,127}$/.test(
        value.identity,
      ) ||
      new TextEncoder().encode(value.identity).length > 229 ||
      typeof value.displayName !== "string" ||
      value.displayName.length === 0 ||
      new TextEncoder().encode(value.displayName).length >
        catalogueLimitsV1.displayNameUtf8BytesMaximum
    )
      fail(["catalogueMetadata", index]);
    if (
      !object(value.availability) ||
      !exactKeys(value.availability, ["platform", "architecture", "status", "bottleTag"])
    )
      fail(["catalogueMetadata", index, "availability"]);
    if (value.availability.platform !== "macos" && value.availability.platform !== "linux")
      fail(["catalogueMetadata", index, "availability", "platform"]);
    if (value.availability.architecture !== "arm64" && value.availability.architecture !== "x86_64")
      fail(["catalogueMetadata", index, "availability", "architecture"]);
    if (!["bottle", "no-bottle", "hard-refused"].includes(String(value.availability.status)))
      fail(["catalogueMetadata", index, "availability", "status"]);
    if (
      value.availability.bottleTag !== null &&
      (typeof value.availability.bottleTag !== "string" ||
        !/^[a-z0-9]+(?:_[a-z0-9]+)*$/.test(value.availability.bottleTag) ||
        new TextEncoder().encode(value.availability.bottleTag).length >
          homebrewInventoryProtocolLimits.bottleTagAsciiBytes)
    )
      fail(["catalogueMetadata", index, "availability", "bottleTag"]);
    if (
      value.availability.bottleTag !== null &&
      !catalogueBottleTagFits(
        value.availability.bottleTag,
        value.availability.platform,
        value.availability.architecture,
      )
    )
      fail(["catalogueMetadata", index, "availability", "bottleTag"]);
    if ((value.availability.status === "bottle") !== (value.availability.bottleTag !== null))
      fail(["catalogueMetadata", index, "availability"]);
    if (
      value.availability.status === "hard-refused" &&
      !(
        value.kind === "cask" &&
        value.availability.platform === "linux" &&
        value.availability.bottleTag === null
      )
    )
      fail(["catalogueMetadata", index, "availability"]);
    if (value.kind === "formula" && value.availability.status === "hard-refused")
      fail(["catalogueMetadata", index, "availability"]);
    if (
      value.kind === "cask" &&
      value.availability.platform === "linux" &&
      value.availability.status !== "hard-refused"
    )
      fail(["catalogueMetadata", index, "availability"]);
    for (const [name, maximum] of [
      ["description", catalogueLimitsV1.descriptionUtf8BytesMaximum],
      ["homepage", catalogueLimitsV1.homepageUtf8BytesMaximum],
      ["availableVersion", catalogueLimitsV1.availableVersionUtf8BytesMaximum],
    ] as const) {
      const text = value[name];
      if (
        !(
          text === null ||
          (typeof text === "string" &&
            text.length > 0 &&
            new TextEncoder().encode(text).length <= maximum)
        )
      )
        fail(["catalogueMetadata", index, name]);
    }
    const order = `${value.kind}\u0000${value.identity}`;
    if (order <= previous) fail(["catalogueMetadata", index]);
    previous = order;
    return value as HomebrewInventoryCatalogueMetadataEntryV2;
  });
}

function reconcileKind<
  Package extends { identity: HomebrewInventoryIdentityV1; outdated: boolean },
>(
  installed: readonly Package[],
  outdated: readonly HomebrewInventoryOutdatedRecordV2[],
  kind: "formulae" | "casks",
  matches: (item: Package, record: HomebrewInventoryOutdatedRecordV2) => boolean,
): void {
  let next = 0;
  let hasOrphan = false;
  // Advance through both sorted lists. Report unmatched records after installed checks.
  installed.forEach((item, index) => {
    let match: HomebrewInventoryOutdatedRecordV2 | undefined;
    let record = outdated[next];
    while (record !== undefined) {
      const order = compareIdentity(item.identity, record.identity, compareMatchingText);
      if (order < 0) break;
      next++;
      if (order === 0) {
        match = record;
        break;
      }
      hasOrphan = true;
      record = outdated[next];
    }
    if (item.outdated !== (match !== undefined)) fail(["installed", kind, index, "outdated"]);
    if (match !== undefined && !matches(item, match)) fail(["outdated", kind]);
  });
  if (hasOrphan || next !== outdated.length) fail(["outdated", kind]);
}

function reconcile(content: HomebrewInventoryContentV2): void {
  reconcileKind(
    content.installed.formulae,
    content.outdated.formulae,
    "formulae",
    (formula, record) => {
      const versions = formula.installed.map(({ version }) => version);
      return (
        record.pinned === formula.pinned &&
        (!record.pinned ||
          (record.pinnedVersion !== null && versions.includes(record.pinnedVersion))) &&
        record.installedVersions.length === versions.length &&
        record.installedVersions.every((version, position) => version === versions[position])
      );
    },
  );
  reconcileKind(
    content.installed.casks,
    content.outdated.casks,
    "casks",
    (cask, record) =>
      record.installedVersions.length === 1 &&
      record.installedVersions[0] === cask.installedVersion &&
      record.pinned === cask.pinned &&
      record.pinnedVersion === cask.pinnedVersion,
  );
}

export function parseHomebrewInventoryContentV2(input: unknown): HomebrewInventoryContentV2 {
  if (
    !object(input) ||
    !exactKeys(input, ["hashRevision", "installed", "outdated", "catalogueMetadata"])
  )
    fail();
  if (input.hashRevision !== homebrewInventoryHashRevisionV2) fail(["hashRevision"]);
  const installed = parseHomebrewInventoryContentV1(input.installed);
  if (
    !object(input.outdated) ||
    !exactKeys(input.outdated, ["sourceFormat", "formulae", "casks"])
  ) {
    fail(["outdated"]);
  }
  if (input.outdated.sourceFormat !== homebrewInventoryOutdatedSourceFormatV2)
    fail(["outdated", "sourceFormat"]);
  const content: HomebrewInventoryContentV2 = {
    hashRevision: homebrewInventoryHashRevisionV2,
    installed,
    outdated: {
      sourceFormat: homebrewInventoryOutdatedSourceFormatV2,
      formulae: parseRecords(input.outdated.formulae, "formula", ["outdated", "formulae"]),
      casks: parseRecords(input.outdated.casks, "cask", ["outdated", "casks"]),
    },
    catalogueMetadata: parseCatalogueMetadata(input.catalogueMetadata),
  };
  reconcile(content);
  return content;
}

function canonicalIdentity(identity: HomebrewInventoryIdentityV1): string {
  return `{"kind":${JSON.stringify(identity.kind)},"tap":${identity.tap === null ? "null" : JSON.stringify(identity.tap)},"token":${JSON.stringify(identity.token)}}`;
}

function canonicalRecord(record: HomebrewInventoryOutdatedRecordV2): string {
  return `{"currentVersion":${JSON.stringify(record.currentVersion)},"identity":${canonicalIdentity(record.identity)},"installedVersions":[${record.installedVersions.map((value) => JSON.stringify(value)).join(",")}],"pinned":${record.pinned ? "true" : "false"},"pinnedVersion":${record.pinnedVersion === null ? "null" : JSON.stringify(record.pinnedVersion)}}`;
}

function canonicalCatalogueMetadata(record: HomebrewInventoryCatalogueMetadataEntryV2): string {
  const availability = `{"architecture":${JSON.stringify(record.availability.architecture)},"bottleTag":${record.availability.bottleTag === null ? "null" : JSON.stringify(record.availability.bottleTag)},"platform":${JSON.stringify(record.availability.platform)},"status":${JSON.stringify(record.availability.status)}}`;
  return `{"availability":${availability},"availableVersion":${record.availableVersion === null ? "null" : JSON.stringify(record.availableVersion)},"description":${record.description === null ? "null" : JSON.stringify(record.description)},"displayName":${JSON.stringify(record.displayName)},"homepage":${record.homepage === null ? "null" : JSON.stringify(record.homepage)},"identity":${JSON.stringify(record.identity)},"kind":${JSON.stringify(record.kind)}}`;
}

export function canonicalizeHomebrewInventoryContentV2(input: unknown): string {
  const content = parseHomebrewInventoryContentV2(input);
  const canonical = `{"catalogueMetadata":[${content.catalogueMetadata.map(canonicalCatalogueMetadata).join(",")}],"hashRevision":${JSON.stringify(content.hashRevision)},"installed":${canonicalizeHomebrewInventoryContentV1(content.installed)},"outdated":{"casks":[${content.outdated.casks.map(canonicalRecord).join(",")}],"formulae":[${content.outdated.formulae.map(canonicalRecord).join(",")}],"sourceFormat":${JSON.stringify(content.outdated.sourceFormat)}}}`;
  if (
    new TextEncoder().encode(canonical).length >
    homebrewInventoryProtocolLimits.canonicalContentBytes
  ) {
    throw new HomebrewInventoryProtocolError("limit-exceeded", {
      limit: "canonicalContentBytes",
    });
  }
  return canonical;
}

export async function hashHomebrewInventoryContentV2(input: unknown): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonicalizeHomebrewInventoryContentV2(input)),
  );
  let binary = "";
  for (const byte of new Uint8Array(digest)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function freeze<T>(value: T): T {
  if (Array.isArray(value)) return Object.freeze(value.map(freeze)) as T;
  if (object(value)) {
    return Object.freeze(
      Object.fromEntries(Object.entries(value).map(([key, child]) => [key, freeze(child)])),
    ) as T;
  }
  return value;
}

export async function createHomebrewInventorySnapshotV2(
  metadataInput: unknown,
  contentInput: unknown,
): Promise<HomebrewInventorySnapshotV2> {
  if (
    !object(metadataInput) ||
    !exactKeys(metadataInput, [
      "collectedAt",
      "agentVersion",
      "endpointUpdateVariant",
      "sourceVersions",
    ]) ||
    (metadataInput.endpointUpdateVariant !== "test" &&
      metadataInput.endpointUpdateVariant !== "production")
  )
    fail();
  const metadata = parseHomebrewInventoryMetadataV1({
    collectedAt: metadataInput.collectedAt,
    agentVersion: metadataInput.agentVersion,
    sourceVersions: metadataInput.sourceVersions,
  });
  const content = parseHomebrewInventoryContentV2(contentInput);
  return freeze({
    ...metadata,
    endpointUpdateVariant: metadataInput.endpointUpdateVariant,
    content,
    contentHash: await hashHomebrewInventoryContentV2(content),
  });
}

export async function verifyHomebrewInventorySnapshotV2(
  input: unknown,
): Promise<HomebrewInventorySnapshotV2> {
  if (
    !object(input) ||
    !exactKeys(input, [
      "collectedAt",
      "agentVersion",
      "endpointUpdateVariant",
      "sourceVersions",
      "content",
      "contentHash",
    ])
  )
    fail();
  const metadata: HomebrewInventoryMetadataV1 = parseHomebrewInventoryMetadataV1({
    collectedAt: input.collectedAt,
    agentVersion: input.agentVersion,
    sourceVersions: input.sourceVersions,
  });
  if (input.endpointUpdateVariant !== "test" && input.endpointUpdateVariant !== "production") {
    fail(["endpointUpdateVariant"]);
  }
  const content = parseHomebrewInventoryContentV2(input.content);
  if (
    typeof input.contentHash !== "string" ||
    !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(input.contentHash)
  )
    fail(["contentHash"]);
  if ((await hashHomebrewInventoryContentV2(content)) !== input.contentHash) {
    throw new HomebrewInventoryProtocolError("digest-mismatch", { path: ["contentHash"] });
  }
  return freeze({
    ...metadata,
    endpointUpdateVariant: input.endpointUpdateVariant,
    content,
    contentHash: input.contentHash,
  });
}
