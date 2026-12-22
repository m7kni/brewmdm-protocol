import { isDeepStrictEqual } from "node:util";
import { gunzipSync } from "node:zlib";

import { RELEASE_VERSION } from "./release-archive.mjs";

// Closed additive inputs for the two reader tiers, including the transitive schema references.
export const readerTierSchemas = Object.freeze([
  "device-authentication-limits.v2.json",
  "effective-policy-limits.v1.json",
  "effective-policy.v6.schema.json",
  "effective-policy.v8.schema.json",
  "effective-policy.v10.schema.json",
  "effective-policy.v11.schema.json",
  "managed-script.v3.schema.json",
  "managed-script-authority-limits.v1.json",
  "reader-capability-candidate.v9.schema.json",
  "managed-script.v2.schema.json",
  "operation.v1.schema.json",
  "reader-capability-candidate.v7.schema.json",
  "reader-capability-candidate.v8.schema.json",
  "tap-operation-limits.v1.json",
  "tap-operation.v1.schema.json",
  "tap-trust-application-report.v2.schema.json",
  "tap-trust-limits.v1.json",
]);
export const readerTierVectors = Object.freeze([
  "effective-policy-v8.json",
  "effective-policy-v10.json",
  "effective-policy-v11.json",
  "reader-capability-candidate-v7.json",
  "reader-capability-candidate-v8.json",
  "tap-trust-application-report-v2.json",
]);
const readerTierData = [
  ...readerTierSchemas.map((name) => `schema/${name}`),
  ...readerTierVectors.map((name) => `vectors/${name}`),
];

export const expectedPackageEntries = Object.freeze(
  [
    "package/LICENSE",
    "package/NOTICE",
    "package/README.md",
    "package/dist/agent-diagnostics-generated.d.ts",
    "package/dist/agent-diagnostics-generated.js",
    "package/dist/agent-diagnostics.d.ts",
    "package/dist/agent-diagnostics.js",
    "package/dist/app-observation-receipts-generated.d.ts",
    "package/dist/app-observation-receipts-generated.js",
    "package/dist/app-observation-receipts.d.ts",
    "package/dist/app-observation-receipts.js",
    "package/dist/brew-command-telemetry-generated.d.ts",
    "package/dist/brew-command-telemetry-generated.js",
    "package/dist/brew-command-telemetry.d.ts",
    "package/dist/brew-command-telemetry.js",
    "package/dist/brew-configuration-generated.d.ts",
    "package/dist/brew-configuration-generated.js",
    "package/dist/brew-configuration-v2-generated.d.ts",
    "package/dist/brew-configuration-v2-generated.js",
    "package/dist/brew-configuration-v3-generated.d.ts",
    "package/dist/brew-configuration-v3-generated.js",
    "package/dist/brew-configuration.d.ts",
    "package/dist/brew-configuration.js",
    "package/dist/errors.d.ts",
    "package/dist/errors.js",
    "package/dist/browser-auth-generated.d.ts",
    "package/dist/browser-auth-generated.js",
    "package/dist/catalogue-generated.d.ts",
    "package/dist/catalogue-generated.js",
    "package/dist/managed-catalogue-generated.d.ts",
    "package/dist/managed-catalogue-generated.js",
    "package/dist/managed-catalogue-v2-generated.d.ts",
    "package/dist/managed-catalogue-v2-generated.js",
    "package/dist/managed-script-generated.d.ts",
    "package/dist/managed-script-generated.js",
    "package/dist/managed-script.d.ts",
    "package/dist/managed-script.js",
    "package/dist/companion-app-runtime-limits-v1-generated.d.ts",
    "package/dist/companion-app-runtime-limits-v1-generated.js",
    "package/dist/companion-notices-generated.d.ts",
    "package/dist/companion-notices-generated.js",
    "package/dist/companion-notices.d.ts",
    "package/dist/companion-notices.js",
    "package/dist/pending-native-updates-generated.d.ts",
    "package/dist/pending-native-updates-generated.js",
    "package/dist/daemon-runtime-limits-v1-generated.d.ts",
    "package/dist/daemon-runtime-limits-v1-generated.js",
    "package/dist/destructive-os-fact-limits-v1-generated.d.ts",
    "package/dist/destructive-os-fact-limits-v1-generated.js",
    "package/dist/endpoint-update-apply-limits-v1-generated.d.ts",
    "package/dist/endpoint-update-apply-limits-v1-generated.js",
    "package/dist/device-authentication.d.ts",
    "package/dist/device-authentication.js",
    "package/dist/device-authentication-limits-v1-generated.d.ts",
    "package/dist/device-authentication-limits-v1-generated.js",
    "package/dist/device-lifecycle-limits-v1-generated.d.ts",
    "package/dist/device-lifecycle-limits-v1-generated.js",
    "package/dist/device-authentication-v2-generated.d.ts",
    "package/dist/device-authentication-v2-generated.js",
    "package/dist/device-authentication-v2.d.ts",
    "package/dist/device-authentication-v2.js",
    "package/dist/preauthorised-enrollment-v2.d.ts",
    "package/dist/preauthorised-enrollment-v2.js",
    "package/dist/device-enrollment-commitment-generated.d.ts",
    "package/dist/device-enrollment-commitment-generated.js",
    "package/dist/device-enrollment-commitment.d.ts",
    "package/dist/device-enrollment-commitment.js",
    "package/dist/device-enrollment-commitment-v2-generated.d.ts",
    "package/dist/device-enrollment-commitment-v2-generated.js",
    "package/dist/device-enrollment-record-generated.d.ts",
    "package/dist/device-enrollment-record-generated.js",
    "package/dist/device-enrollment-runtime-limits-v1-generated.d.ts",
    "package/dist/device-enrollment-runtime-limits-v1-generated.js",
    "package/dist/device-enrollment-successors-generated.d.ts",
    "package/dist/device-enrollment-successors-generated.js",
    "package/dist/device-enrollment-successors.d.ts",
    "package/dist/device-enrollment-successors.js",
    "package/dist/device-inventory-generated.d.ts",
    "package/dist/device-inventory-generated.js",
    "package/dist/device-inventory.d.ts",
    "package/dist/device-inventory.js",
    "package/dist/device-lifecycle.d.ts",
    "package/dist/device-lifecycle.js",
    "package/dist/diagnostics-persistence-directive-generated.d.ts",
    "package/dist/diagnostics-persistence-directive-generated.js",
    "package/dist/effective-policy-generated.d.ts",
    "package/dist/effective-policy-generated.js",
    "package/dist/effective-policy.d.ts",
    "package/dist/effective-policy.js",
    "package/dist/effective-policy-v4.d.ts",
    "package/dist/effective-policy-v4.js",
    "package/dist/effective-policy-v9.d.ts",
    "package/dist/effective-policy-v9.js",
    "package/dist/effective-policy-tap-and-lock-readers.d.ts",
    "package/dist/effective-policy-tap-and-lock-readers.js",
    "package/dist/tap-and-lock-readers-generated.d.ts",
    "package/dist/tap-and-lock-readers-generated.js",
    "package/dist/script-authority-generated.js",
    "package/dist/script-authority-generated.d.ts",
    ...readerTierData.map((entry) => `package/${entry}`),
    "package/dist/local-homebrew-writes-generated.d.ts",
    "package/dist/local-homebrew-writes-generated.js",
    "package/dist/reader-capabilities-v2.d.ts",
    "package/dist/reader-capabilities-v2.js",
    "package/dist/reader-capability-candidate-v3-generated.d.ts",
    "package/dist/reader-capability-candidate-v3-generated.js",
    "package/dist/reader-capability-candidate-v4-generated.d.ts",
    "package/dist/reader-capability-candidate-v4-generated.js",
    "package/dist/reader-capability-candidate-v5-generated.d.ts",
    "package/dist/reader-capability-candidate-v5-generated.js",
    "package/dist/endpoint-secret-generated.d.ts",
    "package/dist/endpoint-secret-generated.js",
    "package/dist/endpoint-secret.d.ts",
    "package/dist/endpoint-secret.js",
    "package/dist/endpoint-log-stream-generated.d.ts",
    "package/dist/endpoint-log-stream-generated.js",
    "package/dist/email-limits-v1-generated.d.ts",
    "package/dist/email-limits-v1-generated.js",
    "package/dist/email-magic-link-limits-v1-generated.d.ts",
    "package/dist/email-magic-link-limits-v1-generated.js",
    "package/dist/email-magic-link-v2-limits-v1-generated.d.ts",
    "package/dist/email-magic-link-v2-limits-v1-generated.js",
    "package/dist/endpoint-update-generated.d.ts",
    "package/dist/endpoint-update-generated.js",
    "package/dist/endpoint-update-json-preflight.d.ts",
    "package/dist/endpoint-update-json-preflight.js",
    "package/dist/endpoint-update.d.ts",
    "package/dist/endpoint-update.js",
    "package/dist/enrollment-response-signing-roots-generated.d.ts",
    "package/dist/enrollment-response-signing-roots-generated.js",
    "package/dist/generated.d.ts",
    "package/dist/generated.js",
    "package/dist/homebrew-containment-report-generated.d.ts",
    "package/dist/homebrew-containment-report-generated.js",
    "package/dist/homebrew-containment-report.d.ts",
    "package/dist/homebrew-containment-report.js",
    "package/dist/homebrew-containment-runtime-limits-v1-generated.d.ts",
    "package/dist/homebrew-containment-runtime-limits-v1-generated.js",
    "package/dist/homebrew-dependency-plan-generated.d.ts",
    "package/dist/homebrew-dependency-plan-generated.js",
    "package/dist/homebrew-dependency-plan.d.ts",
    "package/dist/homebrew-dependency-plan.js",
    "package/dist/homebrew-mirror-configuration-generated.d.ts",
    "package/dist/homebrew-mirror-configuration-generated.js",
    "package/dist/homebrew-mirror-configuration.d.ts",
    "package/dist/homebrew-mirror-configuration.js",
    "package/dist/homebrew-mirror-assignment-generated.d.ts",
    "package/dist/homebrew-mirror-assignment-generated.js",
    "package/dist/homebrew-mirror-assignment.d.ts",
    "package/dist/homebrew-mirror-assignment.js",
    "package/dist/homebrew-mirror-artefact-admission-generated.d.ts",
    "package/dist/homebrew-mirror-artefact-admission-generated.js",
    "package/dist/homebrew-mirror-artefact-admission.d.ts",
    "package/dist/homebrew-mirror-artefact-admission.js",
    "package/dist/homebrew-mirror-artefact-admission-grant-generated.d.ts",
    "package/dist/homebrew-mirror-artefact-admission-grant-generated.js",
    "package/dist/homebrew-mirror-artefact-admission-grant.d.ts",
    "package/dist/homebrew-mirror-artefact-admission-grant.js",
    "package/dist/homebrew-inventory-v2.d.ts",
    "package/dist/homebrew-inventory-v2.js",
    "package/dist/index.d.ts",
    "package/dist/index.js",
    "package/dist/ingress.d.ts",
    "package/dist/ingress.js",
    "package/dist/install-candidate-licence-generated.d.ts",
    "package/dist/install-candidate-licence-generated.js",
    "package/dist/install-candidate-licence.d.ts",
    "package/dist/install-candidate-licence.js",
    "package/dist/invitation-limits-v1-generated.d.ts",
    "package/dist/invitation-limits-v1-generated.js",
    "package/dist/account-driven-limits-v1-generated.d.ts",
    "package/dist/account-driven-limits-v1-generated.js",
    "package/dist/account-driven.d.ts",
    "package/dist/account-driven.js",
    "package/dist/access-control-limits-v1-generated.d.ts",
    "package/dist/access-control-limits-v1-generated.js",
    "package/dist/access-control.d.ts",
    "package/dist/access-control.js",
    "package/dist/oidc-limits-v1-generated.d.ts",
    "package/dist/oidc-limits-v1-generated.js",
    "package/dist/outbox-runtime-limits-v1-generated.d.ts",
    "package/dist/outbox-runtime-limits-v1-generated.js",
    "package/dist/operation-generated.d.ts",
    "package/dist/operation-generated.js",
    "package/dist/operation-campaign-limits-v1-generated.d.ts",
    "package/dist/operation-campaign-limits-v1-generated.js",
    "package/dist/operation.d.ts",
    "package/dist/operation.js",
    "package/dist/tap-operation-generated.d.ts",
    "package/dist/tap-operation-generated.js",
    "package/dist/tap-operation.d.ts",
    "package/dist/tap-operation.js",
    "package/dist/tap-trust-generated.d.ts",
    "package/dist/tap-trust-generated.js",
    "package/dist/tap-trust.d.ts",
    "package/dist/tap-trust.js",
    "package/dist/upgrade-safety-generated.d.ts",
    "package/dist/upgrade-safety-generated.js",
    "package/dist/upgrade-safety.d.ts",
    "package/dist/upgrade-safety.js",
    "package/dist/version-lock-generated.d.ts",
    "package/dist/version-lock-generated.js",
    "package/dist/version-lock.d.ts",
    "package/dist/version-lock.js",
    "package/dist/package-version-order-generated.d.ts",
    "package/dist/package-version-order-generated.js",
    "package/dist/package-version-order.d.ts",
    "package/dist/package-version-order.js",
    "package/dist/policy-application-acknowledgement-generated.d.ts",
    "package/dist/policy-application-acknowledgement-generated.js",
    "package/dist/policy-application-acknowledgement.d.ts",
    "package/dist/policy-application-acknowledgement.js",
    "package/dist/retention-maintenance-limits-v1-generated.d.ts",
    "package/dist/retention-maintenance-limits-v1-generated.js",
    "package/dist/reader-capabilities.d.ts",
    "package/dist/reader-capabilities.js",
    "package/dist/reference.d.ts",
    "package/dist/reference.js",
    "package/dist/report-limits-v1-generated.d.ts",
    "package/dist/report-limits-v1-generated.js",
    "package/dist/runtime-surface-status-generated.d.ts",
    "package/dist/runtime-surface-status-generated.js",
    "package/dist/runtime-surface-status.d.ts",
    "package/dist/runtime-surface-status.js",
    "package/schema/runtime-surface-status-limits.v1.json",
    "package/schema/runtime-surface-status.v1.schema.json",
    "package/schema/effective-policy.v3.schema.json",
    "package/schema/effective-policy.v4.schema.json",
    "package/schema/effective-policy.v5.schema.json",
    "package/schema/managed-script.v1.schema.json",
    "package/schema/managed-script-limits.v1.json",
    "package/schema/managed-script-result.v1.schema.json",
    "package/schema/custom-attributes.v1.schema.json",
    "package/schema/reader-capability-candidate.v2.schema.json",
    "package/schema/reader-capability-candidate.v3.schema.json",
    "package/schema/reader-capability-candidate.v4.schema.json",
    "package/schema/reader-capability-candidate.v5.schema.json",
    "package/schema/device-authentication.v2.schema.json",
    "package/schema/package-version-order-limits.v1.json",
    "package/vectors/package-version-order-v1.json",
    "package/vectors/package-version-order-bytes-v1.json",
    "package/vectors/package-version-order-utf16-v1.json",
    "package/vectors/effective-policy-v4.json",
    "package/vectors/effective-policy-invalid-v4.json",
    "package/vectors/effective-policy-v5.json",
    "package/vectors/managed-script-result-v1.json",
    "package/vectors/managed-script-v1.json",
    "package/vectors/reader-capability-candidate-v2.json",
    "package/vectors/reader-capability-candidate-v3.json",
    "package/vectors/reader-capability-candidate-v4.json",
    "package/vectors/reader-capability-candidate-v5.json",
    "package/vectors/reader-capability-candidate-invalid-v2.json",
    "package/schema/version-lock-visibility-limits.v1.json",
    "package/schema/version-lock-visibility-manifest.v1.schema.json",
    "package/schema/version-lock-application-receipt.v1.schema.json",
    "package/package.json",
    "package/vectors/duplicate-content-key.raw",
    "package/vectors/device-authentication-invalid-v1.json",
    "package/vectors/device-authentication-v1.json",
    "package/vectors/device-authentication-v2.json",
    "package/vectors/device-authentication-invalid-v2.json",
    "package/vectors/device-auth-duplicate-key.raw",
    "package/vectors/device-enrollment-unpaired-surrogate.raw",
    "package/vectors/preauthorised-enrolment-v2.json",
    "package/vectors/preauthorised-enrolment-invalid-v2.json",
    "package/vectors/preauthorised-claim-proof-projection-v1.json",
    "package/vectors/device-enrollment-commitment-v1.json",
    "package/vectors/device-enrollment-record-v1.json",
    "package/vectors/device-enrollment-commitment-v2.json",
    "package/vectors/device-enrollment-successors.json",
    "package/vectors/device-lifecycle-invalid-v1.json",
    "package/vectors/device-lifecycle-v1.json",
    "package/vectors/device-lifecycle-duplicate-key.raw",
    "package/vectors/device-lifecycle-unpaired-surrogate.raw",
    "package/vectors/device-facts-extended-v1.json",
    "package/vectors/device-facts-prefix-observations-v2.json",
    "package/vectors/device-facts-v1.json",
    "package/vectors/device-facts-cases-v3.json",
    "package/vectors/device-facts-invalid-v3.json",
    "package/vectors/device-facts-linux-v3.json",
    "package/vectors/device-facts-macos-v3.json",
    "package/vectors/custom-attribute-definitions-v1.json",
    "package/vectors/custom-attribute-values-v1.json",
    "package/vectors/homebrew-dependency-edges-v1.json",
    "package/vectors/effective-policy-invalid-v2.json",
    "package/vectors/effective-policy-policy-terms-v2.json",
    "package/vectors/effective-policy-v2.json",
    "package/vectors/upgrade-safety-v1.json",
    "package/vectors/version-lock-visibility-v1.json",
    "package/vectors/version-lock-visibility-invalid-v1.json",
    "package/vectors/endpoint-secret-delivery-v1.json",
    "package/vectors/endpoint-update-invalid-v1.json",
    "package/vectors/endpoint-update-package-size-boundaries.v1.json",
    "package/vectors/endpoint-update-validity-boundaries.v1.json",
    "package/vectors/endpoint-update-v1.json",
    "package/vectors/endpoint-log-stream-configuration-v1.json",
    "package/vectors/endpoint-log-stream-configuration-disabled-v1.json",
    "package/vectors/endpoint-log-batch-v1.json",
    "package/vectors/endpoint-log-batch-receipt-v1.json",
    "package/vectors/endpoint-log-batch-refused-receipt-v1.json",
    "package/vectors/diagnostics-persistence-directive-v1.json",
    "package/vectors/homebrew-inventory-v1.json",
    "package/vectors/homebrew-inventory-v2.json",
    "package/vectors/homebrew-dependency-plan-v1.json",
    "package/vectors/homebrew-dependency-plan-v2.json",
    "package/vectors/homebrew-dependency-plan-v3.json",
    "package/vectors/homebrew-containment-report-v1.json",
    "package/vectors/install-candidate-licence-evidence-v1.json",
    "package/vectors/homebrew-mirror-configuration-v1.json",
    "package/vectors/homebrew-mirror-configuration-invalid-v1.json",
    "package/vectors/homebrew-mirror-configuration-duplicate-key.raw",
    "package/vectors/homebrew-mirror-assignment-lifecycle-v1.json",
    "package/vectors/homebrew-mirror-assignment-lifecycle-invalid-v1.json",
    "package/vectors/homebrew-mirror-assignment-duplicate-key.raw",
    "package/vectors/homebrew-mirror-assignment-nested-duplicate-key.raw",
    "package/vectors/homebrew-mirror-assignment-fractional-revision.raw",
    "package/vectors/homebrew-mirror-assignment-exponent-revision.raw",
    "package/vectors/homebrew-mirror-assignment-signed-revision.raw",
    "package/vectors/homebrew-mirror-artefact-admission-v1.json",
    "package/vectors/homebrew-mirror-artefact-admission-invalid-v1.json",
    "package/vectors/homebrew-mirror-artefact-admission-duplicate-key.raw",
    "package/vectors/homebrew-mirror-artefact-admission-fractional-revision.raw",
    "package/vectors/homebrew-mirror-artefact-admission-nested-member.raw",
    "package/vectors/homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
    "package/vectors/homebrew-mirror-artefact-admission-grant-v1.json",
    "package/vectors/homebrew-mirror-artefact-admission-grant-invalid-v1.json",
    "package/vectors/homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
    "package/vectors/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
    "package/vectors/homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
    "package/vectors/homebrew-mirror-artefact-admission-grant-escaped-member.raw",
    "package/vectors/homebrew-mirror-artefact-admission-grant-nested-member.raw",
    "package/vectors/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
    "package/vectors/invalid-manifest.json",
    "package/vectors/operation-offer-v1.json",
    "package/vectors/command-result-v1.json",
    "package/vectors/command-result-invalid-v1.json",
    "package/vectors/operation-output-summary-v1.json",
    "package/vectors/agent-diagnostics-level-v1.json",
    "package/vectors/policy-application-acknowledgement-v1.json",
    "package/vectors/policy-application-acknowledgement-refused-v1.json",
    "package/vectors/policy-application-acknowledgement-failed-v1.json",
    "package/vectors/policy-application-acknowledgement-invalid-v1.json",
    "package/vectors/policy-application-acknowledgement-fractional-integer.raw",
    "package/vectors/policy-application-acknowledgement-exponent-integer.raw",
    "package/vectors/tap-operation-request-v1.json",
    "package/vectors/tap-operation-offer-v1.json",
    "package/vectors/tap-operation-v1.json",
    "package/vectors/unpaired-surrogate.raw",
    "package/vectors/app-observation-receipts-v1.json",
    "package/vectors/companion-notices-v1.json",
    "package/vectors/managed-catalogue-v1.json",
    "package/vectors/managed-catalogue-v2.json",
    "package/vectors/runtime-surface-status-v1.json",
    "package/vectors/runtime-surface-status-invalid-v1.json",
  ].sort(),
);

export const expectedExports = {
  ".": { types: "./dist/index.d.ts", default: "./dist/index.js" },
  ...Object.fromEntries(readerTierData.map((entry) => [`./${entry}`, `./${entry}`])),
  "./vectors/homebrew-inventory-v1.json": "./vectors/homebrew-inventory-v1.json",
  "./vectors/homebrew-inventory-v2.json": "./vectors/homebrew-inventory-v2.json",
  "./vectors/homebrew-dependency-plan-v1.json": "./vectors/homebrew-dependency-plan-v1.json",
  "./vectors/homebrew-dependency-plan-v2.json": "./vectors/homebrew-dependency-plan-v2.json",
  "./vectors/homebrew-dependency-plan-v3.json": "./vectors/homebrew-dependency-plan-v3.json",
  "./vectors/device-enrollment-commitment-v1.json":
    "./vectors/device-enrollment-commitment-v1.json",
  "./vectors/device-enrollment-record-v1.json": "./vectors/device-enrollment-record-v1.json",
  "./vectors/device-enrollment-commitment-v2.json":
    "./vectors/device-enrollment-commitment-v2.json",
  "./vectors/device-enrollment-successors.json": "./vectors/device-enrollment-successors.json",
  "./vectors/homebrew-containment-report-v1.json": "./vectors/homebrew-containment-report-v1.json",
  "./vectors/operation-offer-v1.json": "./vectors/operation-offer-v1.json",
  "./vectors/command-result-v1.json": "./vectors/command-result-v1.json",
  "./vectors/command-result-invalid-v1.json": "./vectors/command-result-invalid-v1.json",
  "./vectors/operation-output-summary-v1.json": "./vectors/operation-output-summary-v1.json",
  "./vectors/endpoint-update-v1.json": "./vectors/endpoint-update-v1.json",
  "./vectors/endpoint-update-invalid-v1.json": "./vectors/endpoint-update-invalid-v1.json",
  "./vectors/endpoint-update-package-size-boundaries.v1.json":
    "./vectors/endpoint-update-package-size-boundaries.v1.json",
  "./vectors/endpoint-update-validity-boundaries.v1.json":
    "./vectors/endpoint-update-validity-boundaries.v1.json",
  "./vectors/device-authentication-v1.json": "./vectors/device-authentication-v1.json",
  "./vectors/device-authentication-v2.json": "./vectors/device-authentication-v2.json",
  "./vectors/homebrew-mirror-configuration-v1.json":
    "./vectors/homebrew-mirror-configuration-v1.json",
  "./vectors/homebrew-mirror-configuration-invalid-v1.json":
    "./vectors/homebrew-mirror-configuration-invalid-v1.json",
  "./vectors/homebrew-mirror-configuration-duplicate-key.raw":
    "./vectors/homebrew-mirror-configuration-duplicate-key.raw",
  "./vectors/homebrew-mirror-assignment-lifecycle-v1.json":
    "./vectors/homebrew-mirror-assignment-lifecycle-v1.json",
  "./vectors/homebrew-mirror-assignment-lifecycle-invalid-v1.json":
    "./vectors/homebrew-mirror-assignment-lifecycle-invalid-v1.json",
  "./vectors/homebrew-mirror-assignment-duplicate-key.raw":
    "./vectors/homebrew-mirror-assignment-duplicate-key.raw",
  "./vectors/homebrew-mirror-assignment-nested-duplicate-key.raw":
    "./vectors/homebrew-mirror-assignment-nested-duplicate-key.raw",
  "./vectors/homebrew-mirror-assignment-fractional-revision.raw":
    "./vectors/homebrew-mirror-assignment-fractional-revision.raw",
  "./vectors/homebrew-mirror-assignment-exponent-revision.raw":
    "./vectors/homebrew-mirror-assignment-exponent-revision.raw",
  "./vectors/homebrew-mirror-assignment-signed-revision.raw":
    "./vectors/homebrew-mirror-assignment-signed-revision.raw",
  "./vectors/homebrew-mirror-artefact-admission-v1.json":
    "./vectors/homebrew-mirror-artefact-admission-v1.json",
  "./vectors/homebrew-mirror-artefact-admission-invalid-v1.json":
    "./vectors/homebrew-mirror-artefact-admission-invalid-v1.json",
  "./vectors/homebrew-mirror-artefact-admission-duplicate-key.raw":
    "./vectors/homebrew-mirror-artefact-admission-duplicate-key.raw",
  "./vectors/homebrew-mirror-artefact-admission-fractional-revision.raw":
    "./vectors/homebrew-mirror-artefact-admission-fractional-revision.raw",
  "./vectors/homebrew-mirror-artefact-admission-nested-member.raw":
    "./vectors/homebrew-mirror-artefact-admission-nested-member.raw",
  "./vectors/homebrew-mirror-artefact-offer-request-leading-zero-version.raw":
    "./vectors/homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
  "./vectors/homebrew-mirror-artefact-admission-grant-v1.json":
    "./vectors/homebrew-mirror-artefact-admission-grant-v1.json",
  "./vectors/homebrew-mirror-artefact-admission-grant-invalid-v1.json":
    "./vectors/homebrew-mirror-artefact-admission-grant-invalid-v1.json",
  "./vectors/homebrew-mirror-artefact-admission-grant-duplicate-key.raw":
    "./vectors/homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
  "./vectors/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw":
    "./vectors/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
  "./vectors/homebrew-mirror-artefact-admission-grant-exponent-revision.raw":
    "./vectors/homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
  "./vectors/homebrew-mirror-artefact-admission-grant-escaped-member.raw":
    "./vectors/homebrew-mirror-artefact-admission-grant-escaped-member.raw",
  "./vectors/homebrew-mirror-artefact-admission-grant-nested-member.raw":
    "./vectors/homebrew-mirror-artefact-admission-grant-nested-member.raw",
  "./vectors/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw":
    "./vectors/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
  "./vectors/invalid-manifest.json": "./vectors/invalid-manifest.json",
  "./vectors/device-authentication-invalid-v1.json":
    "./vectors/device-authentication-invalid-v1.json",
  "./vectors/device-authentication-invalid-v2.json":
    "./vectors/device-authentication-invalid-v2.json",
  "./vectors/device-auth-duplicate-key.raw": "./vectors/device-auth-duplicate-key.raw",
  "./vectors/device-enrollment-unpaired-surrogate.raw":
    "./vectors/device-enrollment-unpaired-surrogate.raw",
  "./vectors/preauthorised-enrolment-v2.json": "./vectors/preauthorised-enrolment-v2.json",
  "./vectors/preauthorised-enrolment-invalid-v2.json":
    "./vectors/preauthorised-enrolment-invalid-v2.json",
  "./vectors/preauthorised-claim-proof-projection-v1.json":
    "./vectors/preauthorised-claim-proof-projection-v1.json",
  "./vectors/device-lifecycle-v1.json": "./vectors/device-lifecycle-v1.json",
  "./vectors/device-lifecycle-invalid-v1.json": "./vectors/device-lifecycle-invalid-v1.json",
  "./vectors/device-lifecycle-duplicate-key.raw": "./vectors/device-lifecycle-duplicate-key.raw",
  "./vectors/device-lifecycle-unpaired-surrogate.raw":
    "./vectors/device-lifecycle-unpaired-surrogate.raw",
  "./vectors/device-facts-extended-v1.json": "./vectors/device-facts-extended-v1.json",
  "./vectors/device-facts-prefix-observations-v2.json":
    "./vectors/device-facts-prefix-observations-v2.json",
  "./vectors/device-facts-v1.json": "./vectors/device-facts-v1.json",
  "./vectors/device-facts-cases-v3.json": "./vectors/device-facts-cases-v3.json",
  "./vectors/device-facts-invalid-v3.json": "./vectors/device-facts-invalid-v3.json",
  "./vectors/device-facts-linux-v3.json": "./vectors/device-facts-linux-v3.json",
  "./vectors/device-facts-macos-v3.json": "./vectors/device-facts-macos-v3.json",
  "./vectors/custom-attribute-definitions-v1.json":
    "./vectors/custom-attribute-definitions-v1.json",
  "./vectors/custom-attribute-values-v1.json": "./vectors/custom-attribute-values-v1.json",
  "./vectors/homebrew-dependency-edges-v1.json": "./vectors/homebrew-dependency-edges-v1.json",
  "./vectors/effective-policy-v2.json": "./vectors/effective-policy-v2.json",
  "./vectors/effective-policy-invalid-v2.json": "./vectors/effective-policy-invalid-v2.json",
  "./vectors/effective-policy-policy-terms-v2.json":
    "./vectors/effective-policy-policy-terms-v2.json",
  "./vectors/upgrade-safety-v1.json": "./vectors/upgrade-safety-v1.json",
  "./vectors/version-lock-visibility-v1.json": "./vectors/version-lock-visibility-v1.json",
  "./vectors/version-lock-visibility-invalid-v1.json":
    "./vectors/version-lock-visibility-invalid-v1.json",
  "./vectors/endpoint-secret-delivery-v1.json": "./vectors/endpoint-secret-delivery-v1.json",
  "./vectors/install-candidate-licence-evidence-v1.json":
    "./vectors/install-candidate-licence-evidence-v1.json",
  "./vectors/agent-diagnostics-level-v1.json": "./vectors/agent-diagnostics-level-v1.json",
  "./vectors/policy-application-acknowledgement-v1.json":
    "./vectors/policy-application-acknowledgement-v1.json",
  "./vectors/policy-application-acknowledgement-refused-v1.json":
    "./vectors/policy-application-acknowledgement-refused-v1.json",
  "./vectors/policy-application-acknowledgement-failed-v1.json":
    "./vectors/policy-application-acknowledgement-failed-v1.json",
  "./vectors/policy-application-acknowledgement-invalid-v1.json":
    "./vectors/policy-application-acknowledgement-invalid-v1.json",
  "./vectors/policy-application-acknowledgement-fractional-integer.raw":
    "./vectors/policy-application-acknowledgement-fractional-integer.raw",
  "./vectors/policy-application-acknowledgement-exponent-integer.raw":
    "./vectors/policy-application-acknowledgement-exponent-integer.raw",
  "./vectors/tap-operation-request-v1.json": "./vectors/tap-operation-request-v1.json",
  "./vectors/tap-operation-offer-v1.json": "./vectors/tap-operation-offer-v1.json",
  "./vectors/tap-operation-v1.json": "./vectors/tap-operation-v1.json",
  "./vectors/endpoint-log-stream-configuration-v1.json":
    "./vectors/endpoint-log-stream-configuration-v1.json",
  "./vectors/endpoint-log-stream-configuration-disabled-v1.json":
    "./vectors/endpoint-log-stream-configuration-disabled-v1.json",
  "./vectors/endpoint-log-batch-v1.json": "./vectors/endpoint-log-batch-v1.json",
  "./vectors/endpoint-log-batch-receipt-v1.json": "./vectors/endpoint-log-batch-receipt-v1.json",
  "./vectors/endpoint-log-batch-refused-receipt-v1.json":
    "./vectors/endpoint-log-batch-refused-receipt-v1.json",
  "./vectors/diagnostics-persistence-directive-v1.json":
    "./vectors/diagnostics-persistence-directive-v1.json",
  "./vectors/duplicate-content-key.raw": "./vectors/duplicate-content-key.raw",
  "./vectors/unpaired-surrogate.raw": "./vectors/unpaired-surrogate.raw",
  "./vectors/app-observation-receipts-v1.json": "./vectors/app-observation-receipts-v1.json",
  "./vectors/companion-notices-v1.json": "./vectors/companion-notices-v1.json",
  "./vectors/managed-catalogue-v1.json": "./vectors/managed-catalogue-v1.json",
  "./vectors/managed-catalogue-v2.json": "./vectors/managed-catalogue-v2.json",
  "./vectors/runtime-surface-status-v1.json": "./vectors/runtime-surface-status-v1.json",
  "./vectors/runtime-surface-status-invalid-v1.json":
    "./vectors/runtime-surface-status-invalid-v1.json",
  "./schema/runtime-surface-status-limits.v1.json":
    "./schema/runtime-surface-status-limits.v1.json",
  "./schema/runtime-surface-status.v1.schema.json":
    "./schema/runtime-surface-status.v1.schema.json",
  "./schema/effective-policy.v3.schema.json": "./schema/effective-policy.v3.schema.json",
  "./schema/effective-policy.v4.schema.json": "./schema/effective-policy.v4.schema.json",
  "./schema/effective-policy.v5.schema.json": "./schema/effective-policy.v5.schema.json",
  "./schema/managed-script.v1.schema.json": "./schema/managed-script.v1.schema.json",
  "./schema/managed-script-limits.v1.json": "./schema/managed-script-limits.v1.json",
  "./schema/managed-script-result.v1.schema.json": "./schema/managed-script-result.v1.schema.json",
  "./schema/custom-attributes.v1.schema.json": "./schema/custom-attributes.v1.schema.json",
  "./schema/reader-capability-candidate.v2.schema.json":
    "./schema/reader-capability-candidate.v2.schema.json",
  "./schema/reader-capability-candidate.v3.schema.json":
    "./schema/reader-capability-candidate.v3.schema.json",
  "./schema/reader-capability-candidate.v4.schema.json":
    "./schema/reader-capability-candidate.v4.schema.json",
  "./schema/reader-capability-candidate.v5.schema.json":
    "./schema/reader-capability-candidate.v5.schema.json",
  "./schema/device-authentication.v2.schema.json": "./schema/device-authentication.v2.schema.json",
  "./schema/package-version-order-limits.v1.json": "./schema/package-version-order-limits.v1.json",
  "./vectors/package-version-order-v1.json": "./vectors/package-version-order-v1.json",
  "./vectors/package-version-order-bytes-v1.json": "./vectors/package-version-order-bytes-v1.json",
  "./vectors/package-version-order-utf16-v1.json": "./vectors/package-version-order-utf16-v1.json",
  "./vectors/effective-policy-v4.json": "./vectors/effective-policy-v4.json",
  "./vectors/effective-policy-invalid-v4.json": "./vectors/effective-policy-invalid-v4.json",
  "./vectors/effective-policy-v5.json": "./vectors/effective-policy-v5.json",
  "./vectors/managed-script-result-v1.json": "./vectors/managed-script-result-v1.json",
  "./vectors/managed-script-v1.json": "./vectors/managed-script-v1.json",
  "./vectors/reader-capability-candidate-v2.json": "./vectors/reader-capability-candidate-v2.json",
  "./vectors/reader-capability-candidate-v3.json": "./vectors/reader-capability-candidate-v3.json",
  "./vectors/reader-capability-candidate-v4.json": "./vectors/reader-capability-candidate-v4.json",
  "./vectors/reader-capability-candidate-v5.json": "./vectors/reader-capability-candidate-v5.json",
  "./vectors/reader-capability-candidate-invalid-v2.json":
    "./vectors/reader-capability-candidate-invalid-v2.json",
  "./schema/version-lock-visibility-limits.v1.json":
    "./schema/version-lock-visibility-limits.v1.json",
  "./schema/version-lock-visibility-manifest.v1.schema.json":
    "./schema/version-lock-visibility-manifest.v1.schema.json",
  "./schema/version-lock-application-receipt.v1.schema.json":
    "./schema/version-lock-application-receipt.v1.schema.json",
};

export function validatePackageEntries(entries) {
  const counts = new Map();
  for (const entry of entries) {
    counts.set(entry, (counts.get(entry) ?? 0) + 1);
  }
  const actual = [...new Set(entries)].sort();
  const duplicates = actual.filter((entry) => counts.get(entry) > 1);
  const missing = expectedPackageEntries.filter((entry) => !actual.includes(entry));
  const unexpected = actual.filter((entry) => !expectedPackageEntries.includes(entry));
  const findings = [];
  if (duplicates.length > 0) {
    findings.push(`package artifact contains duplicate entries: ${duplicates.join(", ")}`);
  }
  if (missing.length > 0) {
    findings.push(`package artifact is missing entries: ${missing.join(", ")}`);
  }
  if (unexpected.length > 0) {
    findings.push(`package artifact contains unexpected entries: ${unexpected.join(", ")}`);
  }
  return findings;
}

export function validatePackedManifest(manifest) {
  const findings = [];
  if (manifest.name !== "@brewmdm/protocol") {
    findings.push("packed package must be named @brewmdm/protocol");
  }
  if (manifest.version !== RELEASE_VERSION) {
    findings.push(`packed package must be version ${RELEASE_VERSION}`);
  }
  if (manifest.license !== "Apache-2.0") {
    findings.push("packed package must declare Apache-2.0");
  }
  if (manifest.type !== "module" || manifest.sideEffects !== false) {
    findings.push("packed package must be a side-effect-free ES module");
  }
  if (!isDeepStrictEqual(manifest.exports, expectedExports)) {
    findings.push("packed package exports do not match the frozen v1 surface");
  }
  if (Object.hasOwn(manifest, "dependencies") || Object.hasOwn(manifest, "optionalDependencies")) {
    findings.push("packed package must have no runtime dependencies");
  }
  return findings;
}

export function packagePayloadEquals(first, second) {
  return gunzipSync(first).equals(gunzipSync(second));
}
