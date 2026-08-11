import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  endpointSecretDeliverySchemaIdV1,
  endpointSecretLimitsV1,
  endpointSecretReceiptSchemaIdV1,
  endpointSecretTransportLimitsV1,
  type EndpointSecretDeliveryV1,
  type EndpointSecretReceiptV1,
} from "./endpoint-secret-generated.js";
export * from "./endpoint-secret-generated.js";

export class EndpointSecretProtocolError extends Error {
  constructor() {
    super("invalid endpoint secret protocol");
  }
}
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const digest = /^[A-Za-z0-9_-]{43}$/u;
const environmentName = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const encoder = new TextEncoder();
const object = (value: unknown, keys: readonly string[]): value is Record<string, unknown> =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Object.keys(value).length === keys.length &&
  keys.every((key) => Object.hasOwn(value, key));
const text = (value: unknown): value is string => typeof value === "string";
const common = (value: Record<string, unknown>): boolean =>
  text(value.operationId) &&
  uuid.test(value.operationId) &&
  text(value.deliveryAttemptId) &&
  uuid.test(value.deliveryAttemptId) &&
  text(value.offerDigest) &&
  digest.test(value.offerDigest) &&
  text(value.deliveryId) &&
  uuid.test(value.deliveryId);
function name(value: unknown): value is string {
  return (
    text(value) &&
    encoder.encode(value).byteLength <=
      endpointSecretLimitsV1.environmentVariableNameAsciiBytesMaximum &&
    environmentName.test(value)
  );
}
function parse(bytes: Uint8Array): Record<string, unknown> {
  try {
    return decodeStrictProtocolJSONObject(
      bytes,
      endpointSecretTransportLimitsV1.outerIngressBytes,
      endpointSecretTransportLimitsV1.nestingDepth,
      endpointSecretTransportLimitsV1.aggregateJsonNodes,
    );
  } catch {
    throw new EndpointSecretProtocolError();
  }
}

export function decodeEndpointSecretDeliveryV1(bytes: Uint8Array): EndpointSecretDeliveryV1 {
  const value = parse(bytes);
  const keys = [
    "schemaId",
    "protocolVersion",
    "operationId",
    "deliveryAttemptId",
    "offerDigest",
    "deliveryId",
    "bindings",
  ];
  if (
    !object(value, keys) ||
    value.schemaId !== endpointSecretDeliverySchemaIdV1 ||
    value.protocolVersion !== 1 ||
    !common(value) ||
    !Array.isArray(value.bindings) ||
    value.bindings.length === 0 ||
    value.bindings.length > endpointSecretLimitsV1.deliverySecretsMaximum
  )
    throw new EndpointSecretProtocolError();
  let previous = "";
  for (const binding of value.bindings) {
    if (
      !object(binding, ["secretId", "revisionId", "environmentVariableName", "wrappedValue"]) ||
      !text(binding.secretId) ||
      !uuid.test(binding.secretId) ||
      !text(binding.revisionId) ||
      !uuid.test(binding.revisionId) ||
      !name(binding.environmentVariableName) ||
      binding.environmentVariableName <= previous ||
      !text(binding.wrappedValue) ||
      binding.wrappedValue.length === 0 ||
      binding.wrappedValue.includes("\0") ||
      encoder.encode(binding.wrappedValue).byteLength >
        endpointSecretLimitsV1.wrappedValueUtf8BytesMaximum
    )
      throw new EndpointSecretProtocolError();
    previous = binding.environmentVariableName;
  }
  return value as unknown as EndpointSecretDeliveryV1;
}

export function decodeEndpointSecretReceiptV1(bytes: Uint8Array): EndpointSecretReceiptV1 {
  const value = parse(bytes);
  const keys = [
    "schemaId",
    "protocolVersion",
    "operationId",
    "deliveryAttemptId",
    "offerDigest",
    "deliveryId",
    "bindings",
    "acceptedAt",
  ];
  if (
    !object(value, keys) ||
    value.schemaId !== endpointSecretReceiptSchemaIdV1 ||
    value.protocolVersion !== 1 ||
    !common(value) ||
    typeof value.acceptedAt !== "number" ||
    !Number.isSafeInteger(value.acceptedAt) ||
    value.acceptedAt < 0 ||
    value.acceptedAt > endpointSecretTransportLimitsV1.maximumSafeInteger ||
    !Array.isArray(value.bindings) ||
    value.bindings.length === 0 ||
    value.bindings.length > endpointSecretLimitsV1.deliverySecretsMaximum
  )
    throw new EndpointSecretProtocolError();
  let previous = "";
  for (const binding of value.bindings) {
    if (
      !object(binding, ["secretId", "revisionId", "environmentVariableName"]) ||
      !text(binding.secretId) ||
      !uuid.test(binding.secretId) ||
      !text(binding.revisionId) ||
      !uuid.test(binding.revisionId) ||
      !name(binding.environmentVariableName) ||
      binding.environmentVariableName <= previous
    )
      throw new EndpointSecretProtocolError();
    previous = binding.environmentVariableName;
  }
  return value as unknown as EndpointSecretReceiptV1;
}
