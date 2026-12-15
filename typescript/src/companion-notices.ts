import { type CatalogueLocalMacOSUserV1, catalogueLimitsV1 } from "./catalogue-generated.js";
import {
  type CompanionNoticesMessageV1,
  type CompanionNoticesOperationV1,
  type CompanionNoticesOSUpdateV1,
  type CompanionNoticesPendingChangesV1,
  type CompanionNoticesQueryRequestV1,
  type CompanionNoticesQueryResponseV1,
  type CompanionNoticesReceiptRequestV1,
  type CompanionNoticesReceiptResponseV1,
  companionNoticesLimitsV1 as limits,
} from "./companion-notices-generated.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 } from "./device-authentication-v2-generated.js";
import { commandLimitsV1 } from "./operation-generated.js";
import {
  type PendingNativeUpdatesProcessV1,
  type PendingNativeUpdatesResponseV1,
  type PendingNativeUpdatesUpdateV1,
  pendingNativeUpdatesSchemaIdV1,
} from "./pending-native-updates-generated.js";

const auth = deviceAuthenticationLimitsV2;
const encoder = new TextEncoder();
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const nilUuid = "00000000-0000-0000-0000-000000000000";
// Same segment grammar as the catalogue's qualified identity; the total byte cap is separate.
const packagePattern =
  /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}\/[a-z0-9][a-z0-9+@._-]{0,127}$/;
const osVersionComponent = /^(?:0|[1-9][0-9]*)$/;
const buildPattern = /^[0-9]+[A-Z][0-9]+[a-z]?$/;
const calendarPattern =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:(?:\.([0-9]{1,9}))?(Z))?$/;

type CalendarTime = { second: number; nanos: number };

/** Decode only the notice query request. The caller supplies authenticated local-user context. */
export function decodeCompanionNoticesQueryRequestV1(
  bytes: Uint8Array,
): CompanionNoticesQueryRequestV1 {
  const value = exact(packet(bytes, auth.authenticationIngressBytes), [
    "schemaVersion",
    "localUser",
  ]);
  return { schemaVersion: limits.formatVersion, localUser: localUser(value.localUser) };
}

/** Decode a complete notice query success. The returned records are display data only. */
export function decodeCompanionNoticesQueryResponseV1(
  bytes: Uint8Array,
): CompanionNoticesQueryResponseV1 {
  const value = exact(packet(bytes, limits.responseBytes), [
    "schemaVersion",
    "messages",
    "messagesTruncated",
    "pendingChanges",
  ]);
  return {
    schemaVersion: limits.formatVersion,
    messages: list(value.messages, limits.deviceMessages).map(message),
    messagesTruncated: bool(value.messagesTruncated),
    pendingChanges: pendingChanges(value.pendingChanges),
  };
}

/** Decode only the notice receipt request; decoding does not authorise a receipt. */
export function decodeCompanionNoticesReceiptRequestV1(
  bytes: Uint8Array,
): CompanionNoticesReceiptRequestV1 {
  const value = exact(packet(bytes, auth.authenticationIngressBytes), [
    "schemaVersion",
    "messageId",
    "event",
    "localUser",
  ]);
  return {
    schemaVersion: limits.formatVersion,
    messageId: uuid(value.messageId),
    event: member(value.event, ["displayed", "acknowledged"]),
    localUser: localUser(value.localUser),
  };
}

/** Decode a complete notice receipt success. Match its message ID to the request before applying it. */
export function decodeCompanionNoticesReceiptResponseV1(
  bytes: Uint8Array,
): CompanionNoticesReceiptResponseV1 {
  const value = exact(packet(bytes, limits.responseBytes), ["schemaVersion", "receipt"]);
  const row = exact(value.receipt, ["messageId", "displayedAt", "acknowledgedAt"]);
  const displayedAt = text(row.displayedAt);
  const displayed = calendar(displayedAt, true);
  const acknowledgedAt = row.acknowledgedAt === null ? null : text(row.acknowledgedAt);
  if (acknowledgedAt !== null && compareTime(calendar(acknowledgedAt, true), displayed) < 0)
    invalid("receipt time order");
  return {
    schemaVersion: limits.formatVersion,
    receipt: { messageId: uuid(row.messageId), displayedAt, acknowledgedAt },
  };
}

/** Decode the separately selected read success. A deadline or process sample grants no authority. */
export function decodePendingNativeUpdatesResponseV1(
  bytes: Uint8Array,
): PendingNativeUpdatesResponseV1 {
  const value = exact(
    decodeStrictProtocolJSONObject(
      bytes,
      limits.responseBytes,
      auth.nestingDepth,
      auth.aggregateJsonNodes,
      new Set(),
      true,
    ),
    ["schemaId", "state", "updates"],
  );
  if (value.schemaId !== pendingNativeUpdatesSchemaIdV1)
    invalid("pending native updates schema ID");
  const state = member(value.state, ["known", "incomplete"]);
  const seen = new Set<string>();
  let previous: { deadline: CalendarTime; id: string } | undefined;
  const updates = list(value.updates, limits.deviceChanges).map(
    (value): PendingNativeUpdatesUpdateV1 => {
      const row = exact(value, ["itemId", "title", "targetVersion", "deadlineAt", "process"]);
      const itemId = uuid(row.itemId);
      const deadlineAt = text(row.deadlineAt);
      const deadline = calendar(deadlineAt, true);
      const order = previous === undefined ? 1 : compareTime(deadline, previous.deadline);
      if (
        seen.has(itemId) ||
        order < 0 ||
        (order === 0 && previous !== undefined && itemId <= previous.id)
      )
        invalid("duplicate or unordered pending native update");
      seen.add(itemId);
      previous = { deadline, id: itemId };
      return {
        itemId,
        deadlineAt,
        title: nativeCatalogueText(row.title),
        targetVersion: nativeCatalogueText(row.targetVersion),
        process: nativeProcess(row.process),
      };
    },
  );
  return { schemaId: pendingNativeUpdatesSchemaIdV1, state, updates };
}

function nativeCatalogueText(value: unknown): string {
  const content = text(value);
  if (
    content.length === 0 ||
    encoder.encode(content).length > catalogueLimitsV1.managedTextUtf8BytesMaximum ||
    /^\p{White_Space}|\p{White_Space}$/u.test(content)
  )
    invalid("native catalogue text");
  for (const scalar of content) {
    const code = scalar.charCodeAt(0);
    if (code < 0x20 || code === 0x7f) invalid("native catalogue text control");
  }
  return content;
}

function nativeProcess(value: unknown): PendingNativeUpdatesProcessV1 {
  if (value === null || typeof value !== "object" || !("result" in value))
    invalid("process evidence");
  switch (value.result) {
    case "observed": {
      const row = exact(value, ["result", "observedAt", "runningState"]);
      const observedAt = text(row.observedAt);
      calendar(observedAt, true);
      return {
        result: "observed",
        observedAt,
        runningState: member(row.runningState, ["running", "not-running"]),
      };
    }
    case "stale": {
      const row = exact(value, ["result", "observedAt"]);
      const observedAt = text(row.observedAt);
      calendar(observedAt, true);
      return { result: "stale", observedAt };
    }
    case "unknown":
      exact(value, ["result"]);
      return { result: "unknown" };
    default:
      return invalid("process evidence result");
  }
}

function packet(bytes: Uint8Array, cap: number): Record<string, unknown> {
  // The only numbers in any notice packet are the version and local-user integers.
  const value = decodeStrictProtocolJSONObject(
    bytes,
    cap,
    auth.nestingDepth,
    auth.aggregateJsonNodes,
    new Set(),
    true,
  );
  if (value.schemaVersion !== limits.formatVersion) invalid("schema version");
  return value;
}

function localUser(value: unknown): CatalogueLocalMacOSUserV1 {
  const user = exact(value, ["kind", "uid", "auditSessionId"]);
  if (user.kind !== "local-macos-user") invalid("local user kind");
  return {
    kind: user.kind,
    uid: integer(
      user.uid,
      catalogueLimitsV1.localUserUIDMinimum,
      catalogueLimitsV1.localUserUIDMaximum,
    ),
    auditSessionId: integer(
      user.auditSessionId,
      catalogueLimitsV1.localUserAuditSessionIDMinimum,
      catalogueLimitsV1.localUserAuditSessionIDMaximum,
    ),
  };
}

function message(value: unknown): CompanionNoticesMessageV1 {
  const row = exact(value, [
    "id",
    "title",
    "body",
    "deadlineText",
    "sentAt",
    "expiresAt",
    "displayed",
    "acknowledged",
  ]);
  const sentAt = text(row.sentAt);
  const expiresAt = text(row.expiresAt);
  if (compareTime(calendar(expiresAt, true), calendar(sentAt, true)) <= 0)
    invalid("message time order");
  const displayed = bool(row.displayed);
  const acknowledged = bool(row.acknowledged);
  if (acknowledged && !displayed) invalid("message acknowledgement");
  return {
    id: uuid(row.id),
    title: displayText(row.title, limits.titleMaximumCharacters),
    body: displayText(row.body, limits.bodyMaximumCharacters),
    deadlineText:
      row.deadlineText === null
        ? null
        : displayText(row.deadlineText, limits.deadlineTextMaximumCharacters),
    sentAt,
    expiresAt,
    displayed,
    acknowledged,
  };
}

function pendingChanges(value: unknown): CompanionNoticesPendingChangesV1 {
  const changes = exact(value, ["osUpdateState", "osUpdates", "operations", "operationsTruncated"]);
  const osUpdateState = member(changes.osUpdateState, ["known", "unknown", "not-enrolled"]);
  const osUpdates = list(changes.osUpdates, limits.deviceChanges);
  if (osUpdateState === "not-enrolled" && osUpdates.length !== 0)
    invalid("OS updates without enrolment");
  return {
    osUpdateState,
    osUpdates: orderedOSUpdates(osUpdates),
    operations: list(changes.operations, limits.deviceChanges).map(operation),
    operationsTruncated: bool(changes.operationsTruncated),
  };
}

function orderedOSUpdates(values: unknown[]): CompanionNoticesOSUpdateV1[] {
  let previous: CalendarTime | undefined;
  const targets = new Set<string>();
  return values.map((value) => {
    const row = exact(value, ["targetOsVersion", "targetBuildVersion", "deadlineLocal"]);
    const targetOsVersion = text(row.targetOsVersion);
    const targetBuildVersion =
      row.targetBuildVersion === null ? null : text(row.targetBuildVersion);
    const components = targetOsVersion.split(".");
    if (
      !components.every((part) => osVersionComponent.test(part)) ||
      (targetBuildVersion !== null && !buildPattern.test(targetBuildVersion))
    )
      invalid("OS target");
    const deadlineLocal = text(row.deadlineLocal);
    const deadline = calendar(deadlineLocal, false);
    if (previous !== undefined && compareTime(deadline, previous) < 0) invalid("OS deadline order");
    previous = deadline;
    // Keep arbitrary-width canonical components as digits; converting them to numbers
    // could make distinct versions equal. Strip only trailing zero components.
    while (components.length > 1 && components.at(-1) === "0") components.pop();
    const key = JSON.stringify([components.join("."), targetBuildVersion]);
    if (targets.has(key)) invalid("duplicate OS target");
    targets.add(key);
    return { targetOsVersion, targetBuildVersion, deadlineLocal };
  });
}

function operation(value: unknown): CompanionNoticesOperationV1 {
  const row = exact(value, [
    "id",
    "action",
    "packageKind",
    "packageIdentity",
    "state",
    "notBefore",
    "expiresAt",
  ]);
  const packageIdentity = text(row.packageIdentity);
  if (
    encoder.encode(packageIdentity).byteLength > commandLimitsV1.packageIdentityUtf8Bytes ||
    !packagePattern.test(packageIdentity)
  )
    invalid("package identity");
  const state = member(row.state, ["scheduled", "queued", "running"]);
  const expiresAt = text(row.expiresAt);
  const expiry = calendar(expiresAt, true);
  const notBefore = row.notBefore === null ? null : text(row.notBefore);
  if (state === "scheduled") {
    if (notBefore === null || compareTime(calendar(notBefore, true), expiry) >= 0)
      invalid("schedule time order");
  } else if (notBefore !== null) {
    invalid("non-scheduled start time");
  }
  return {
    id: uuid(row.id),
    action: member(row.action, ["install", "upgrade", "uninstall"]),
    packageKind: member(row.packageKind, ["formula", "cask"]),
    packageIdentity,
    state,
    notBefore,
    expiresAt,
  };
}

function calendar(value: string, utc: boolean): CalendarTime {
  const match = calendarPattern.exec(value);
  if (match === null || utc !== (match[8] === "Z")) invalid("timestamp form");
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = month === 2 ? (leap ? 29 : 28) : [4, 6, 9, 11].includes(month) ? 30 : 31;
  if (
    year === 0 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > days ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  )
    invalid("Gregorian timestamp");
  // Order validated calendar fields numerically, keeping the fraction separate so
  // neither a Date conversion nor floating-point seconds can lose nanoseconds.
  return {
    second: ((((year * 100 + month) * 100 + day) * 100 + hour) * 100 + minute) * 100 + second,
    nanos: Number((match[7] ?? "").padEnd(9, "0")),
  };
}

function compareTime(a: CalendarTime, b: CalendarTime): number {
  return a.second - b.second || a.nanos - b.nanos;
}

function exact<K extends string>(value: unknown, keys: readonly K[]): Record<K, unknown> {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== keys.length ||
    !keys.every((key) => Object.hasOwn(value, key))
  )
    invalid("object members");
  return value as Record<K, unknown>;
}

function list(value: unknown, cap: number): unknown[] {
  if (!Array.isArray(value) || value.length > cap) invalid("list bounds");
  return value;
}

function integer(value: unknown, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max)
    invalid("local user integer range");
  return value;
}

function member<T extends string>(value: unknown, choices: readonly T[]): T {
  const choice = choices.find((candidate) => candidate === value);
  if (choice === undefined) invalid("unknown vocabulary");
  return choice;
}

function bool(value: unknown): boolean {
  if (typeof value !== "boolean") invalid("boolean");
  return value;
}

function text(value: unknown): string {
  if (typeof value !== "string") invalid("string");
  return value;
}

function displayText(value: unknown, cap: number): string {
  const content = text(value);
  if (content.includes("\0") || !/\P{White_Space}/u.test(content)) invalid("display text");
  let count = 0;
  // Strict JSON preflight has already rejected unpaired surrogates.
  for (const _ of content) {
    count += 1;
    if (count > cap) invalid("display text length");
  }
  return content;
}

function uuid(value: unknown): string {
  const id = text(value);
  if (!uuidPattern.test(id) || id === nilUuid) invalid("UUID");
  return id;
}

function invalid(reason: string): never {
  throw new TypeError(`invalid companion notices packet: ${reason}`);
}
