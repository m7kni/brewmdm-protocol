import {
  homebrewDependencyPlanDomainV1,
  homebrewDependencyPlanProtocolVersionV1,
  homebrewPolicyOperationsV1,
  type HomebrewPolicyOperationV1,
} from "./homebrew-dependency-plan-generated.js";
import {
  effectivePolicyProtocolLimitsV2,
  effectivePolicyProtocolSchemaConstraintsV2,
  effectivePolicyProtocolSchemaPatternsV2,
} from "./effective-policy-generated.js";
import { EffectivePolicyProtocolError } from "./effective-policy.js";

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

function frame(values: readonly Uint8Array[]): Uint8Array {
  const width = effectivePolicyProtocolLimitsV2.frameLengthBytes;
  const maximum = 2 ** (width * 8) - 1;
  const output = new Uint8Array(values.reduce((total, value) => total + width + value.length, 0));
  let offset = 0;
  for (const value of values) {
    if (value.length > maximum) invalid();
    let length = value.length;
    for (let index = width - 1; index >= 0; index -= 1) {
      output[offset + index] = length & 0xff;
      length >>>= 8;
    }
    output.set(value, offset + width);
    offset += width + value.length;
  }
  return output;
}

export function buildHomebrewDependencyPlanBytesV1(
  operation: HomebrewPolicyOperationV1,
  target: string,
  identities: readonly string[],
): Uint8Array {
  if (!homebrewPolicyOperationsV1.includes(operation) || !validIdentity(target)) invalid();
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
