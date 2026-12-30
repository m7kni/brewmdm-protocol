import {
  homebrewDependencyPlanDomainV1,
  homebrewDependencyPlanProtocolVersionV1,
  homebrewDependencyPlanProtocolVersionV2,
  homebrewDependencyPlanProtocolVersionV3,
  homebrewDependencyPlanTargetKindsV1,
  homebrewPackageKindsV1,
  homebrewPolicyOperationsV1,
  type HomebrewDependencyPlanTargetV1,
  type HomebrewPackageReferenceV1,
  type HomebrewPolicyOperationV1,
} from "./homebrew-dependency-plan-generated.js";
import { tapOperationLimitsV1 } from "./tap-operation-generated.js";
import {
  effectivePolicyProtocolLimitsV2,
  effectivePolicyProtocolSchemaConstraintsV2,
  effectivePolicyProtocolSchemaPatternsV2,
} from "./effective-policy-generated.js";
import { EffectivePolicyProtocolError } from "./effective-policy.js";
import { encodeFrames } from "./wire-codecs.js";

const encoder = new TextEncoder();
const identityPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicyPackageIdentity,
);

function invalid(): never {
  throw new EffectivePolicyProtocolError("invalid-envelope");
}

function validIdentity(value: string): boolean {
  return (
    encoder.encode(value).length <=
      effectivePolicyProtocolSchemaConstraintsV2.effectivePolicyPackageIdentityMaxLength &&
    identityPattern.test(value)
  );
}

const tapIdentityPattern = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}$/u;

function validPackageOperation(value: HomebrewPolicyOperationV1): boolean {
  return value !== "tap-add" && homebrewPolicyOperationsV1.includes(value);
}

function validTapIdentity(value: string): boolean {
  return (
    encoder.encode(value).length <= tapOperationLimitsV1.tapNameUTF8Bytes &&
    tapIdentityPattern.test(value)
  );
}

function frame(values: readonly Uint8Array[]): Uint8Array {
  return encodeFrames(values, effectivePolicyProtocolLimitsV2.frameLengthBytes, invalid);
}

export function buildHomebrewDependencyPlanBytesV1(
  operation: HomebrewPolicyOperationV1,
  target: string,
  identities: readonly string[],
): Uint8Array {
  if (!validPackageOperation(operation) || !validIdentity(target)) invalid();
  let targetSeen = false;
  for (let index = 0; index < identities.length; index += 1) {
    const identity = identities[index];
    if (
      identity === undefined ||
      !validIdentity(identity) ||
      (index > 0 && (identities[index - 1] ?? "") >= identity)
    ) {
      invalid();
    }
    if (identity === target) targetSeen = true;
  }
  if (!targetSeen) invalid();
  return frame([
    encoder.encode(homebrewDependencyPlanDomainV1),
    Uint8Array.of(homebrewDependencyPlanProtocolVersionV1),
    encoder.encode(operation),
    encoder.encode(target),
    ...identities.map((identity) => encoder.encode(identity)),
  ]);
}

export async function hashHomebrewDependencyPlanV1(
  operation: HomebrewPolicyOperationV1,
  target: string,
  identities: readonly string[],
): Promise<Uint8Array> {
  const bytes = Uint8Array.from(buildHomebrewDependencyPlanBytesV1(operation, target, identities));
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

function compareReferences(
  left: HomebrewPackageReferenceV1,
  right: HomebrewPackageReferenceV1,
): number {
  const kind = compareUTF8(left.kind, right.kind);
  return kind === 0 ? compareUTF8(left.identity, right.identity) : kind;
}

function compareUTF8(left: string, right: string): number {
  const leftBytes = encoder.encode(left);
  const rightBytes = encoder.encode(right);
  const length = Math.min(leftBytes.length, rightBytes.length);
  for (let index = 0; index < length; index += 1) {
    if (leftBytes[index]! < rightBytes[index]!) return -1;
    if (leftBytes[index]! > rightBytes[index]!) return 1;
  }
  return leftBytes.length - rightBytes.length;
}

function validReference(value: HomebrewPackageReferenceV1): boolean {
  return homebrewPackageKindsV1.includes(value.kind) && validIdentity(value.identity);
}

function targetMatchesReference(
  target: HomebrewDependencyPlanTargetV1,
  reference: HomebrewPackageReferenceV1,
): boolean {
  return target.kind === reference.kind && target.identity === reference.identity;
}

export function canonicalizeHomebrewPackageReferencesV1(
  references: readonly HomebrewPackageReferenceV1[],
): readonly HomebrewPackageReferenceV1[] {
  const canonical = references.map((reference) => ({ ...reference })).sort(compareReferences);
  for (let index = 0; index < canonical.length; index += 1) {
    const reference = canonical[index];
    if (
      reference === undefined ||
      !validReference(reference) ||
      (index > 0 && compareReferences(canonical[index - 1]!, reference) === 0)
    ) {
      invalid();
    }
  }
  return canonical;
}

export function buildHomebrewDependencyPlanBytesV2(
  operation: HomebrewPolicyOperationV1,
  target: HomebrewPackageReferenceV1,
  references: readonly HomebrewPackageReferenceV1[],
): Uint8Array {
  if (!validPackageOperation(operation) || !validReference(target)) invalid();
  let targetSeen = false;
  for (let index = 0; index < references.length; index += 1) {
    const reference = references[index];
    if (
      reference === undefined ||
      !validReference(reference) ||
      (index > 0 && compareReferences(references[index - 1]!, reference) >= 0)
    ) {
      invalid();
    }
    targetSeen ||= compareReferences(reference, target) === 0;
  }
  if (!targetSeen) invalid();
  return frame([
    encoder.encode(homebrewDependencyPlanDomainV1),
    Uint8Array.of(homebrewDependencyPlanProtocolVersionV2),
    encoder.encode(operation),
    encoder.encode(target.kind),
    encoder.encode(target.identity),
    ...references.flatMap((reference) => [
      encoder.encode(reference.kind),
      encoder.encode(reference.identity),
    ]),
  ]);
}

export async function hashHomebrewDependencyPlanV2(
  operation: HomebrewPolicyOperationV1,
  target: HomebrewPackageReferenceV1,
  references: readonly HomebrewPackageReferenceV1[],
): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.digest(
      "SHA-256",
      Uint8Array.from(buildHomebrewDependencyPlanBytesV2(operation, target, references)),
    ),
  );
}

export function buildHomebrewDependencyPlanBytesV3(
  operation: HomebrewPolicyOperationV1,
  target: HomebrewDependencyPlanTargetV1,
  references: readonly HomebrewPackageReferenceV1[],
): Uint8Array {
  if (
    !homebrewPolicyOperationsV1.includes(operation) ||
    !homebrewDependencyPlanTargetKindsV1.includes(target.kind)
  )
    invalid();
  if (operation === "tap-add") {
    if (target.kind !== "tap" || !validTapIdentity(target.identity) || references.length !== 0)
      invalid();
  } else {
    if (target.kind === "tap" || !validIdentity(target.identity)) invalid();
    let targetSeen = false;
    for (let index = 0; index < references.length; index += 1) {
      const reference = references[index];
      if (
        reference === undefined ||
        !validReference(reference) ||
        (index > 0 && compareReferences(references[index - 1]!, reference) >= 0)
      )
        invalid();
      targetSeen ||= targetMatchesReference(target, reference);
    }
    if (!targetSeen) invalid();
  }
  return frame([
    encoder.encode(homebrewDependencyPlanDomainV1),
    Uint8Array.of(homebrewDependencyPlanProtocolVersionV3),
    encoder.encode(operation),
    encoder.encode(target.kind),
    encoder.encode(target.identity),
    ...references.flatMap((reference) => [
      encoder.encode(reference.kind),
      encoder.encode(reference.identity),
    ]),
  ]);
}

export async function hashHomebrewDependencyPlanV3(
  operation: HomebrewPolicyOperationV1,
  target: HomebrewDependencyPlanTargetV1,
  references: readonly HomebrewPackageReferenceV1[],
): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.digest(
      "SHA-256",
      Uint8Array.from(buildHomebrewDependencyPlanBytesV3(operation, target, references)),
    ),
  );
}
