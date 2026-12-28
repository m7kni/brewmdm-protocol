import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { renderAppObservationReceiptsBindings } from "./generate-app-observation-receipts.mjs";
import { renderCompanionNoticesBindings } from "./generate-companion-notices.mjs";
import { renderDefinitionFilesBindings } from "./generate-definition-files.mjs";
import { renderManagedCatalogueBindings } from "./generate-managed-catalogue.mjs";
import { renderScriptWorkBindings } from "./generate-script-work.mjs";
import { renderUbuntuSecurityUpdateBindings } from "./generate-ubuntu-security-update.mjs";
import { renderHomebrewInventoryGoSource } from "./generate-homebrew-inventory-go.mjs";
import { renderHomebrewDependencyPlanBindings } from "./generate-homebrew-dependency-plan.mjs";
import {
  renderEnrollmentCommitmentBindings,
  renderEnrollmentCommitmentV2Bindings,
} from "./generate-enrollment-commitment.mjs";
import { renderHomebrewContainmentReportBindings } from "./generate-homebrew-containment-report.mjs";
import { renderOperationBindings } from "./generate-operation.mjs";
import {
  renderEndpointUpdateBindings,
  renderEndpointUpdatePublishedTestVectorsSwift,
} from "./generate-endpoint-update.mjs";
import { renderEnrollmentResponseSigningRootsBindings } from "./generate-enrollment-response-signing-roots.mjs";
import { renderAgentDiagnosticsBindings } from "./generate-agent-diagnostics.mjs";
import { renderBrewCommandTelemetryBindings } from "./generate-brew-command-telemetry.mjs";
import {
  renderBrewConfigurationBindings,
  renderBrewConfigurationV2Bindings,
  renderBrewConfigurationV3Bindings,
} from "./generate-brew-configuration.mjs";
import { renderHomebrewMirrorConfigurationBindings } from "./generate-homebrew-mirror-configuration.mjs";
import { renderHomebrewMirrorAssignmentBindings } from "./generate-homebrew-mirror-assignment.mjs";
import { renderHomebrewMirrorArtefactAdmissionBindings } from "./generate-homebrew-mirror-artefact-admission.mjs";
import { renderHomebrewMirrorArtefactAdmissionGrantBindings } from "./generate-homebrew-mirror-artefact-admission-grant.mjs";

type JsonObject = Record<string, unknown>;

const typescriptRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryRoot = resolve(typescriptRoot, "..");
const sourcePaths = {
  content: resolve(repositoryRoot, "schema/homebrew-inventory-content.v1.schema.json"),
  metadata: resolve(repositoryRoot, "schema/homebrew-inventory-metadata.v1.schema.json"),
  snapshot: resolve(repositoryRoot, "schema/homebrew-inventory-snapshot.v1.schema.json"),
  contentV2: resolve(repositoryRoot, "schema/homebrew-inventory-content.v2.schema.json"),
  snapshotV2: resolve(repositoryRoot, "schema/homebrew-inventory-snapshot.v2.schema.json"),
  limits: resolve(repositoryRoot, "schema/protocol-limits.v1.json"),
  dependencyPlan: resolve(repositoryRoot, "schema/homebrew-dependency-plan.v1.json"),
  dependencyPlanV2: resolve(repositoryRoot, "schema/homebrew-dependency-plan.v2.json"),
  dependencyPlanV3: resolve(repositoryRoot, "schema/homebrew-dependency-plan.v3.json"),
  enrollmentCommitmentLimits: resolve(
    repositoryRoot,
    "schema/device-enrollment-commitment-limits.v1.json",
  ),
  enrollmentCommitmentSchema: resolve(
    repositoryRoot,
    "schema/device-enrollment-commitment.v1.schema.json",
  ),
  enrollmentCommitmentV2Limits: resolve(
    repositoryRoot,
    "schema/device-enrollment-commitment-v2-limits.v1.json",
  ),
  enrollmentCommitmentV2Schema: resolve(
    repositoryRoot,
    "schema/device-enrollment-commitment.v2.schema.json",
  ),
  enrollmentRecordSchema: resolve(repositoryRoot, "schema/device-enrollment-record.v1.schema.json"),
  containmentReportLimits: resolve(
    repositoryRoot,
    "schema/homebrew-containment-report-limits.v1.json",
  ),
  containmentReportSchema: resolve(
    repositoryRoot,
    "schema/homebrew-containment-report.v1.schema.json",
  ),
  commandLimits: resolve(repositoryRoot, "schema/command-limits.v1.json"),
  operationOutputLimits: resolve(repositoryRoot, "schema/operation-output-limits.v1.json"),
  operationTransportLimits: resolve(repositoryRoot, "schema/operation-transport-limits.v1.json"),
  operationCampaignLimits: resolve(repositoryRoot, "schema/operation-campaign-limits.v1.json"),
  operationSchema: resolve(repositoryRoot, "schema/operation.v1.schema.json"),
  operationOutputSummarySchema: resolve(
    repositoryRoot,
    "schema/operation-output-summary.v1.schema.json",
  ),
  effectivePolicyLimits: resolve(repositoryRoot, "schema/effective-policy-limits.v1.json"),
  browserAuthLimits: resolve(repositoryRoot, "schema/browser-auth-limits.v1.json"),
  emailLimits: resolve(repositoryRoot, "schema/email-limits.v1.json"),
  emailMagicLinkLimits: resolve(repositoryRoot, "schema/email-magic-link-limits.v1.json"),
  oidcLimits: resolve(repositoryRoot, "schema/oidc-limits.v1.json"),
  accountDrivenLimits: resolve(repositoryRoot, "schema/account-driven-limits.v1.json"),
  accessControlLimits: resolve(repositoryRoot, "schema/access-control-limits.v1.json"),
  retentionMaintenanceLimits: resolve(
    repositoryRoot,
    "schema/retention-maintenance-limits.v1.json",
  ),
  homebrewContainmentRuntimeLimits: resolve(
    repositoryRoot,
    "schema/homebrew-containment-runtime-limits.v1.json",
  ),
  companionAppRuntimeLimits: resolve(repositoryRoot, "schema/companion-app-runtime-limits.v1.json"),
  deviceEnrollmentRuntimeLimits: resolve(
    repositoryRoot,
    "schema/device-enrollment-runtime-limits.v1.json",
  ),
  outboxRuntimeLimits: resolve(repositoryRoot, "schema/outbox-runtime-limits.v1.json"),
  daemonRuntimeLimits: resolve(repositoryRoot, "schema/daemon-runtime-limits.v1.json"),
  destructiveOSFactLimits: resolve(repositoryRoot, "schema/destructive-os-fact-limits.v1.json"),
  runtimeSurfaceStatusLimits: resolve(
    repositoryRoot,
    "schema/runtime-surface-status-limits.v1.json",
  ),
  runtimeSurfaceStatusSchema: resolve(
    repositoryRoot,
    "schema/runtime-surface-status.v1.schema.json",
  ),
  endpointUpdateApplyLimits: resolve(repositoryRoot, "schema/endpoint-update-apply-limits.v1.json"),
  catalogueLimits: resolve(repositoryRoot, "schema/catalogue-limits.v1.json"),
  catalogueEntrySchema: resolve(repositoryRoot, "schema/catalogue-entry.v1.schema.json"),
  catalogueRequestSchema: resolve(repositoryRoot, "schema/catalogue-request.v1.schema.json"),
  managedCatalogueSchema: resolve(repositoryRoot, "schema/managed-catalogue.v1.schema.json"),
  managedCatalogueVector: resolve(repositoryRoot, "vectors/managed-catalogue-v1.json"),
  managedCatalogueV2Schema: resolve(repositoryRoot, "schema/managed-catalogue.v2.schema.json"),
  managedCatalogueV2Vector: resolve(repositoryRoot, "vectors/managed-catalogue-v2.json"),
  managedCatalogueV3Schema: resolve(repositoryRoot, "schema/managed-catalogue.v3.schema.json"),
  managedCatalogueV3Vector: resolve(repositoryRoot, "vectors/managed-catalogue-v3.json"),
  managedCatalogueV4Schema: resolve(repositoryRoot, "schema/managed-catalogue.v4.schema.json"),
  managedCatalogueV4Vector: resolve(repositoryRoot, "vectors/managed-catalogue-v4.json"),
  appObservationLimits: resolve(repositoryRoot, "schema/app-observation-receipts-limits.v1.json"),
  appObservationSchema: resolve(repositoryRoot, "schema/app-observation-receipts.v1.schema.json"),
  appObservationVector: resolve(repositoryRoot, "vectors/app-observation-receipts-v1.json"),
  appObservationSchemaV2: resolve(repositoryRoot, "schema/app-observation-receipts.v2.schema.json"),
  appObservationVectorV2: resolve(repositoryRoot, "vectors/app-observation-receipts-v2.json"),
  definitionFilesLimits: resolve(repositoryRoot, "schema/definition-files-limits.v1.json"),
  definitionFilesSchema: resolve(repositoryRoot, "schema/definition-files.v1.schema.json"),
  definitionFilesVector: resolve(repositoryRoot, "vectors/definition-files-v1.json"),
  scriptWorkLimits: resolve(repositoryRoot, "schema/script-work-limits.v1.json"),
  scriptWorkSchema: resolve(repositoryRoot, "schema/script-work.v1.schema.json"),
  scriptWorkRunSchema: resolve(repositoryRoot, "schema/script-work-run.v1.schema.json"),
  scriptWorkStatusSchema: resolve(repositoryRoot, "schema/script-work-status.v1.schema.json"),
  scriptWorkVector: resolve(repositoryRoot, "vectors/script-work-v1.json"),
  ubuntuSecurityUpdateLimits: resolve(
    repositoryRoot,
    "schema/ubuntu-security-update-limits.v1.json",
  ),
  ubuntuSecurityUpdateRequestSchema: resolve(
    repositoryRoot,
    "schema/ubuntu-security-update-request.v1.schema.json",
  ),
  ubuntuSecurityUpdateStatusSchema: resolve(
    repositoryRoot,
    "schema/ubuntu-security-update-status.v1.schema.json",
  ),
  ubuntuSecurityUpdateResultSchema: resolve(
    repositoryRoot,
    "schema/ubuntu-security-update-result.v1.schema.json",
  ),
  ubuntuSecurityUpdateVector: resolve(repositoryRoot, "vectors/ubuntu-security-update-v1.json"),
  companionNoticesLimits: resolve(repositoryRoot, "schema/companion-notices-limits.v1.json"),
  companionNoticesSchema: resolve(repositoryRoot, "schema/companion-notices.v1.schema.json"),
  companionNoticesVector: resolve(repositoryRoot, "vectors/companion-notices-v1.json"),
  reportLimits: resolve(repositoryRoot, "schema/report-limits.v1.json"),
  endpointUpdateLimits: resolve(repositoryRoot, "schema/endpoint-update-limits.v1.json"),
  endpointUpdateManifest: resolve(repositoryRoot, "schema/endpoint-update-manifest.v1.schema.json"),
  endpointUpdateDelivery: resolve(repositoryRoot, "schema/endpoint-update-delivery.v1.schema.json"),
  agentDiagnosticsLimits: resolve(repositoryRoot, "schema/agent-diagnostics-limits.v1.json"),
  agentDiagnosticsConfiguration: resolve(
    repositoryRoot,
    "schema/agent-diagnostics-configuration.v1.schema.json",
  ),
  brewCommandTelemetryLimits: resolve(
    repositoryRoot,
    "schema/brew-command-telemetry-limits.v1.json",
  ),
  brewCommandTelemetrySchema: resolve(
    repositoryRoot,
    "schema/brew-command-telemetry.v1.schema.json",
  ),
  brewConfigurationLimits: resolve(repositoryRoot, "schema/brew-configuration-limits.v1.json"),
  brewConfigurationSchema: resolve(repositoryRoot, "schema/brew-configuration.v1.schema.json"),
  brewConfigurationV2Limits: resolve(repositoryRoot, "schema/brew-configuration-v2-limits.v1.json"),
  brewConfigurationV2Schema: resolve(repositoryRoot, "schema/brew-configuration.v2.schema.json"),
  brewConfigurationV3Limits: resolve(repositoryRoot, "schema/brew-configuration-v3-limits.v1.json"),
  brewConfigurationV3Schema: resolve(repositoryRoot, "schema/brew-configuration.v3.schema.json"),
  homebrewMirrorConfigurationLimits: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-configuration-limits.v1.json",
  ),
  homebrewMirrorConfigurationSchema: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-configuration.v1.schema.json",
  ),
  homebrewMirrorAssignmentLimits: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-assignment-limits.v1.json",
  ),
  homebrewMirrorAssignmentSchema: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-assignment.v1.schema.json",
  ),
  homebrewMirrorAssignmentReceiptSchema: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-assignment-receipt.v1.schema.json",
  ),
  homebrewMirrorEffectiveReportSchema: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-effective-report.v1.schema.json",
  ),
  homebrewMirrorArtefactAdmissionLimits: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-artefact-admission-limits.v1.json",
  ),
  homebrewMirrorArtefactOfferRequestSchema: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-artefact-offer-request.v1.schema.json",
  ),
  homebrewMirrorArtefactAdmissionSchema: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-artefact-admission.v1.schema.json",
  ),
  homebrewMirrorArtefactAdmissionGrantLimits: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-artefact-admission-grant-limits.v1.json",
  ),
  homebrewMirrorArtefactAdmissionGrantSchema: resolve(
    repositoryRoot,
    "schema/homebrew-mirror-artefact-admission-grant.v1.schema.json",
  ),
  tapOperationLimits: resolve(repositoryRoot, "schema/tap-operation-limits.v1.json"),
  endpointUpdateRolloutLimits: resolve(
    repositoryRoot,
    "schema/endpoint-update-rollout-limits.v1.json",
  ),
  endpointUpdateRollout: resolve(repositoryRoot, "schema/endpoint-update-rollout.v1.schema.json"),
  rollbackDirective: resolve(repositoryRoot, "schema/rollback-directive.v1.schema.json"),
  endpointUpdateTrustRoots: resolve(repositoryRoot, "schema/endpoint-update-trust-roots.v1.json"),
  enrollmentResponseSigningRoots: resolve(
    repositoryRoot,
    "schema/enrollment-response-signing-roots.v1.json",
  ),
  deviceAdmissionLimits: resolve(repositoryRoot, "schema/device-admission-limits.v1.json"),
  deviceAuthenticationV2Limits: resolve(
    repositoryRoot,
    "schema/device-authentication-limits.v2.json",
  ),
  deviceAuthenticationV2Schema: resolve(
    repositoryRoot,
    "schema/device-authentication.v2.schema.json",
  ),
  deviceAuthenticationLimits: resolve(
    repositoryRoot,
    "schema/device-authentication-limits.v1.json",
  ),
  deviceLifecycleLimits: resolve(repositoryRoot, "schema/device-lifecycle-limits.v1.json"),
  deviceLifecycleSchema: resolve(repositoryRoot, "schema/device-lifecycle.v1.schema.json"),
  deviceEnrollmentV2Schema: resolve(repositoryRoot, "schema/device-enrollment.v2.schema.json"),
  effectivePolicySchema: resolve(repositoryRoot, "schema/effective-policy.v2.schema.json"),
  trustBootstrapSchema: resolve(repositoryRoot, "schema/policy-trust-bootstrap.v2.schema.json"),
  trustTransitionSchema: resolve(repositoryRoot, "schema/policy-trust-transition.v2.schema.json"),
  golden: resolve(repositoryRoot, "vectors/valid/homebrew-inventory-v1.json"),
  goldenV2: resolve(repositoryRoot, "vectors/valid/homebrew-inventory-v2.json"),
  dependencyPlanVector: resolve(repositoryRoot, "vectors/valid/homebrew-dependency-plan-v1.json"),
  dependencyPlanVectorV2: resolve(repositoryRoot, "vectors/valid/homebrew-dependency-plan-v2.json"),
  dependencyPlanVectorV3: resolve(repositoryRoot, "vectors/valid/homebrew-dependency-plan-v3.json"),
  enrollmentCommitmentVector: resolve(
    repositoryRoot,
    "vectors/valid/device-enrollment-commitment-v1.json",
  ),
  enrollmentRecordVector: resolve(repositoryRoot, "vectors/valid/device-enrollment-record-v1.json"),
  enrollmentCommitmentV2Vector: resolve(
    repositoryRoot,
    "vectors/valid/device-enrollment-commitment-v2.json",
  ),
  enrollmentSuccessorsVector: resolve(
    repositoryRoot,
    "vectors/valid/device-enrollment-successors.json",
  ),
  containmentReportVector: resolve(
    repositoryRoot,
    "vectors/valid/homebrew-containment-report-v1.json",
  ),
  operationOfferVector: resolve(repositoryRoot, "vectors/valid/operation-offer-v1.json"),
  commandResultVector: resolve(repositoryRoot, "vectors/valid/command-result-v1.json"),
  commandResultInvalid: resolve(repositoryRoot, "vectors/invalid/command-result-v1.json"),
  operationOutputSummaryVector: resolve(
    repositoryRoot,
    "vectors/valid/operation-output-summary-v1.json",
  ),
  endpointUpdateVector: resolve(repositoryRoot, "vectors/valid/endpoint-update-v1.json"),
  endpointUpdateInvalid: resolve(repositoryRoot, "vectors/invalid/endpoint-update-v1.json"),
  endpointUpdatePackageSizeBoundaries: resolve(
    repositoryRoot,
    "vectors/endpoint-update-package-size-boundaries.v1.json",
  ),
  endpointUpdateValidityBoundaries: resolve(
    repositoryRoot,
    "vectors/endpoint-update-validity-boundaries.v1.json",
  ),
  deviceAuthentication: resolve(repositoryRoot, "vectors/valid/device-authentication-v1.json"),
  deviceAuthenticationV2: resolve(repositoryRoot, "vectors/valid/device-authentication-v2.json"),
  homebrewMirrorConfiguration: resolve(
    repositoryRoot,
    "vectors/valid/homebrew-mirror-configuration-v1.json",
  ),
  homebrewMirrorConfigurationInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-configuration-v1.json",
  ),
  homebrewMirrorConfigurationDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-configuration-duplicate-key.raw",
  ),
  homebrewMirrorAssignmentLifecycle: resolve(
    repositoryRoot,
    "vectors/valid/homebrew-mirror-assignment-lifecycle-v1.json",
  ),
  homebrewMirrorAssignmentLifecycleInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-assignment-lifecycle-v1.json",
  ),
  homebrewMirrorAssignmentDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-assignment-duplicate-key.raw",
  ),
  homebrewMirrorAssignmentNestedDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-assignment-nested-duplicate-key.raw",
  ),
  homebrewMirrorAssignmentFractionalRevision: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-assignment-fractional-revision.raw",
  ),
  homebrewMirrorAssignmentExponentRevision: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-assignment-exponent-revision.raw",
  ),
  homebrewMirrorAssignmentSignedRevision: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-assignment-signed-revision.raw",
  ),
  homebrewMirrorArtefactAdmission: resolve(
    repositoryRoot,
    "vectors/valid/homebrew-mirror-artefact-admission-v1.json",
  ),
  homebrewMirrorArtefactAdmissionInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-v1.json",
  ),
  homebrewMirrorArtefactAdmissionDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-duplicate-key.raw",
  ),
  homebrewMirrorArtefactAdmissionFractionalRevision: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-fractional-revision.raw",
  ),
  homebrewMirrorArtefactAdmissionNestedMember: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-nested-member.raw",
  ),
  homebrewMirrorArtefactOfferRequestLeadingZeroVersion: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
  ),
  homebrewMirrorArtefactAdmissionGrant: resolve(
    repositoryRoot,
    "vectors/valid/homebrew-mirror-artefact-admission-grant-v1.json",
  ),
  homebrewMirrorArtefactAdmissionGrantInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-grant-v1.json",
  ),
  homebrewMirrorArtefactAdmissionGrantDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantFractionalTimestamp: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantExponentRevision: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantEscapedMember: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-grant-escaped-member.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantNestedMember: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-grant-nested-member.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantLeadingZeroVersion: resolve(
    repositoryRoot,
    "vectors/invalid/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
  ),
  invalid: resolve(repositoryRoot, "vectors/invalid/manifest.json"),
  deviceAuthenticationInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/device-authentication-v1.json",
  ),
  deviceAuthenticationV2Invalid: resolve(
    repositoryRoot,
    "vectors/invalid/device-authentication-v2.json",
  ),
  deviceAuthenticationDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/device-auth-duplicate-key.raw",
  ),
  deviceEnrollmentSurrogate: resolve(
    repositoryRoot,
    "vectors/invalid/device-enrollment-unpaired-surrogate.raw",
  ),
  preauthorisedEnrolment: resolve(repositoryRoot, "vectors/valid/preauthorised-enrolment-v2.json"),
  preauthorisedEnrolmentInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/preauthorised-enrolment-v2.json",
  ),
  preauthorisedClaimProofProjection: resolve(
    repositoryRoot,
    "vectors/valid/preauthorised-claim-proof-projection-v1.json",
  ),
  deviceLifecycle: resolve(repositoryRoot, "vectors/valid/device-lifecycle-v1.json"),
  deviceLifecycleInvalid: resolve(repositoryRoot, "vectors/invalid/device-lifecycle-v1.json"),
  deviceLifecycleDuplicate: resolve(
    repositoryRoot,
    "vectors/invalid/device-lifecycle-duplicate-key.raw",
  ),
  deviceLifecycleSurrogate: resolve(
    repositoryRoot,
    "vectors/invalid/device-lifecycle-unpaired-surrogate.raw",
  ),
  effectivePolicy: resolve(repositoryRoot, "vectors/valid/effective-policy-v2.json"),
  effectivePolicyInvalid: resolve(repositoryRoot, "vectors/invalid/effective-policy-v2.json"),
  runtimeSurfaceStatus: resolve(repositoryRoot, "vectors/valid/runtime-surface-status-v1.json"),
  runtimeSurfaceStatusInvalid: resolve(
    repositoryRoot,
    "vectors/invalid/runtime-surface-status-v1.json",
  ),
  duplicate: resolve(repositoryRoot, "vectors/invalid/duplicate-content-key.raw"),
  surrogate: resolve(repositoryRoot, "vectors/invalid/unpaired-surrogate.raw"),
} as const;
const browserAuthOutputs = {
  typescript: resolve(typescriptRoot, "src/browser-auth-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/BrowserAuthV1Constants.swift",
  ),
  go: resolve(repositoryRoot, "go/browserauth/generated.go"),
} as const;
const wave4AuthOutputs = {
  deviceAuthenticationV1: {
    typescript: resolve(typescriptRoot, "src/device-authentication-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/DeviceAuthenticationLimitsV1.swift",
    ),
  },
  deviceLifecycleV1: {
    typescript: resolve(typescriptRoot, "src/device-lifecycle-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/DeviceLifecycleLimitsV1.swift",
    ),
  },
  accessControl: {
    typescript: resolve(typescriptRoot, "src/access-control-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/AccessControlLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/accesscontrol/generated.go"),
  },
  accountDriven: {
    typescript: resolve(typescriptRoot, "src/account-driven-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/AccountDrivenLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/accountdriven/generated.go"),
  },
  email: {
    typescript: resolve(typescriptRoot, "src/email-limits-v1-generated.ts"),
    swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/EmailLimitsV1.swift"),
    go: resolve(repositoryRoot, "go/email/email_limits_v1_generated.go"),
  },
  emailMagicLink: {
    typescript: resolve(typescriptRoot, "src/email-magic-link-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/EmailMagicLinkLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/wave4auth/email_magic_link_limits_v1_generated.go"),
  },
  oidc: {
    typescript: resolve(typescriptRoot, "src/oidc-limits-v1-generated.ts"),
    swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/OIDCLimitsV1.swift"),
    go: resolve(repositoryRoot, "go/wave4auth/oidc_limits_v1_generated.go"),
  },
  retentionMaintenance: {
    typescript: resolve(typescriptRoot, "src/retention-maintenance-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/RetentionMaintenanceLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/maintenance/retention_maintenance_limits_v1_generated.go"),
  },
  homebrewContainmentRuntime: {
    typescript: resolve(typescriptRoot, "src/homebrew-containment-runtime-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/HomebrewContainmentRuntimeLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/homebrew_containment_runtime_limits_v1_generated.go"),
  },
  companionAppRuntime: {
    typescript: resolve(typescriptRoot, "src/companion-app-runtime-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/CompanionAppRuntimeLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/companion_app_runtime_limits_v1_generated.go"),
  },
  deviceEnrollmentRuntime: {
    typescript: resolve(typescriptRoot, "src/device-enrollment-runtime-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/DeviceEnrollmentRuntimeLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/device_enrollment_runtime_limits_v1_generated.go"),
  },
  outboxRuntime: {
    typescript: resolve(typescriptRoot, "src/outbox-runtime-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/OutboxRuntimeLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/outbox_runtime_limits_v1_generated.go"),
  },
  daemonRuntime: {
    typescript: resolve(typescriptRoot, "src/daemon-runtime-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/DaemonRuntimeLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/daemon_runtime_limits_v1_generated.go"),
  },
  endpointUpdateApply: {
    typescript: resolve(typescriptRoot, "src/endpoint-update-apply-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/EndpointUpdateApplyLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/endpoint_update_apply_limits_v1_generated.go"),
  },
  destructiveOSFact: {
    typescript: resolve(typescriptRoot, "src/destructive-os-fact-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/DestructiveOSFactLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/destructive_os_fact_limits_v1_generated.go"),
  },
  operationCampaign: {
    typescript: resolve(typescriptRoot, "src/operation-campaign-limits-v1-generated.ts"),
    swift: resolve(
      repositoryRoot,
      "swift/Sources/BrewMDMProtocol/Generated/OperationCampaignLimitsV1.swift",
    ),
    go: resolve(repositoryRoot, "go/protocol/operation_campaign_limits_v1_generated.go"),
  },
} as const;
const runtimeSurfaceStatusOutputs = {
  schema: sourcePaths.runtimeSurfaceStatusSchema,
  typescript: resolve(typescriptRoot, "src/runtime-surface-status-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/RuntimeSurfaceStatusV1.swift",
  ),
  go: resolve(repositoryRoot, "go/runtimesurfacestatus/generated.go"),
} as const;
const endpointUpdateOutputs = {
  typescript: resolve(typescriptRoot, "src/endpoint-update-generated.ts"),
  swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/EndpointUpdateV1.swift"),
  go: resolve(repositoryRoot, "go/endpointupdate/generated.go"),
} as const;
const enrollmentResponseSigningRootsOutputs = {
  typescript: resolve(typescriptRoot, "src/enrollment-response-signing-roots-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/EnrollmentResponseSigningRootsV1.swift",
  ),
  go: resolve(repositoryRoot, "go/enrollmentresponsetrust/generated.go"),
} as const;
const agentDiagnosticsOutputs = {
  typescript: resolve(typescriptRoot, "src/agent-diagnostics-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/AgentDiagnosticsV1.swift",
  ),
  go: resolve(repositoryRoot, "go/agentdiagnostics/generated.go"),
} as const;
const brewCommandTelemetryOutputs = {
  typescript: resolve(typescriptRoot, "src/brew-command-telemetry-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/BrewCommandTelemetryV1.swift",
  ),
  go: resolve(repositoryRoot, "go/brewcommandtelemetry/generated.go"),
} as const;
const brewConfigurationOutputs = {
  typescript: resolve(typescriptRoot, "src/brew-configuration-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/BrewConfigurationV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/brew_configuration_generated.go"),
} as const;
const brewConfigurationV2Outputs = {
  typescript: resolve(typescriptRoot, "src/brew-configuration-v2-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/BrewConfigurationV2.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/brew_configuration_v2_generated.go"),
} as const;
const brewConfigurationV3Outputs = {
  typescript: resolve(typescriptRoot, "src/brew-configuration-v3-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/BrewConfigurationV3.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/brew_configuration_v3_generated.go"),
} as const;
const homebrewMirrorConfigurationOutputs = {
  typescript: resolve(typescriptRoot, "src/homebrew-mirror-configuration-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/HomebrewMirrorConfigurationV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/homebrew_mirror_configuration_generated.go"),
} as const;
const homebrewMirrorAssignmentOutputs = {
  typescript: resolve(typescriptRoot, "src/homebrew-mirror-assignment-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/HomebrewMirrorAssignmentV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/homebrew_mirror_assignment_generated.go"),
} as const;
const homebrewMirrorArtefactAdmissionOutputs = {
  typescript: resolve(typescriptRoot, "src/homebrew-mirror-artefact-admission-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/HomebrewMirrorArtefactAdmissionV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/homebrew_mirror_artefact_admission_generated.go"),
} as const;
const homebrewMirrorArtefactAdmissionGrantOutputs = {
  typescript: resolve(typescriptRoot, "src/homebrew-mirror-artefact-admission-grant-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/HomebrewMirrorArtefactAdmissionGrantV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/homebrew_mirror_artefact_admission_grant_generated.go"),
} as const;
const endpointUpdatePublishedTestVectorsSwiftOutput = resolve(
  repositoryRoot,
  "swift/Sources/BrewMDMProtocolTestTrust/Generated/EndpointUpdatePublishedTestVectorsV1.swift",
);
const deviceAdmissionOutputs = {
  go: resolve(repositoryRoot, "go/deviceadmission/generated.go"),
} as const;
const deviceAuthenticationV2Outputs = {
  typescript: resolve(typescriptRoot, "src/device-authentication-v2-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/DeviceAuthenticationV2Constants.swift",
  ),
  go: resolve(repositoryRoot, "go/deviceauthv2/generated.go"),
} as const;
const deviceLifecycleOutputs = {
  go: resolve(repositoryRoot, "go/devicelifecycle/generated.go"),
} as const;
const catalogueOutputs = {
  typescript: resolve(typescriptRoot, "src/catalogue-generated.ts"),
  swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/CatalogueV1.swift"),
  go: resolve(repositoryRoot, "go/catalogue/generated.go"),
} as const;
const managedCatalogueOutputs = {
  typescript: resolve(typescriptRoot, "src/managed-catalogue-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/ManagedCatalogueV1.swift",
  ),
  go: resolve(repositoryRoot, "go/catalogue/managed_generated.go"),
} as const;
const managedCatalogueV2Outputs = {
  typescript: resolve(typescriptRoot, "src/managed-catalogue-v2-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/ManagedCatalogueV2.swift",
  ),
  go: resolve(repositoryRoot, "go/catalogue/managed_v2_generated.go"),
} as const;
const managedCatalogueV3Outputs = {
  typescript: resolve(typescriptRoot, "src/managed-catalogue-v3-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/ManagedCatalogueV3.swift",
  ),
  go: resolve(repositoryRoot, "go/catalogue/managed_v3_generated.go"),
} as const;
const managedCatalogueV4Outputs = {
  typescript: resolve(typescriptRoot, "src/managed-catalogue-v4-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/ManagedCatalogueV4.swift",
  ),
  go: resolve(repositoryRoot, "go/catalogue/managed_v4_generated.go"),
} as const;
const appObservationOutputs = {
  typescript: resolve(typescriptRoot, "src/app-observation-receipts-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/AppObservationReceiptsV1.swift",
  ),
  go: resolve(repositoryRoot, "go/appobservation/generated.go"),
} as const;
const definitionFilesOutputs = {
  typescript: resolve(typescriptRoot, "src/definition-files-generated.ts"),
  swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/DefinitionFilesV1.swift"),
  go: resolve(repositoryRoot, "go/definitionfiles/generated.go"),
} as const;
const scriptWorkOutputs = {
  typescript: resolve(typescriptRoot, "src/script-work-generated.ts"),
  swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/ScriptWorkV1.swift"),
  go: resolve(repositoryRoot, "go/protocol/script_work_generated.go"),
} as const;
const ubuntuSecurityUpdateOutputs = {
  typescript: resolve(typescriptRoot, "src/ubuntu-security-update-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/UbuntuSecurityUpdateV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/ubuntu_security_update_generated.go"),
} as const;
const companionNoticesOutputs = {
  typescript: resolve(typescriptRoot, "src/companion-notices-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/CompanionNoticesV1.swift",
  ),
  go: resolve(repositoryRoot, "go/companionnotices/generated.go"),
} as const;
const reportOutputs = {
  typescript: resolve(typescriptRoot, "src/report-limits-v1-generated.ts"),
  swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/ReportLimitsV1.swift"),
  go: resolve(repositoryRoot, "go/report/generated.go"),
} as const;
const outputPath = resolve(typescriptRoot, "src/generated.ts");
const inventoryGoOutput = resolve(repositoryRoot, "go/protocol/homebrew_inventory_generated.go");
const dependencyPlanOutputs = {
  typescript: resolve(typescriptRoot, "src/homebrew-dependency-plan-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/HomebrewDependencyPlanV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/homebrew_dependency_plan_generated.go"),
} as const;
const enrollmentCommitmentOutputs = {
  typescript: resolve(typescriptRoot, "src/device-enrollment-commitment-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/DeviceEnrollmentCommitmentV1.swift",
  ),
  go: resolve(repositoryRoot, "go/enrollmentcommitment/generated.go"),
} as const;
const enrollmentCommitmentV2Outputs = {
  typescript: resolve(typescriptRoot, "src/device-enrollment-commitment-v2-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/DeviceEnrollmentCommitmentV2.swift",
  ),
  go: resolve(repositoryRoot, "go/enrollmentcommitment/generated_v2.go"),
} as const;
const enrollmentRecordOutputs = {
  typescript: resolve(typescriptRoot, "src/device-enrollment-record-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/DeviceEnrollmentRecordV1.swift",
  ),
  go: resolve(repositoryRoot, "go/enrollmentrecord/generated.go"),
} as const;
const containmentReportOutputs = {
  typescript: resolve(typescriptRoot, "src/homebrew-containment-report-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/HomebrewContainmentReportV1.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/homebrew_containment_report_generated.go"),
} as const;
const operationOutputs = {
  typescript: resolve(typescriptRoot, "src/operation-generated.ts"),
  swift: resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/OperationV1.swift"),
  go: resolve(repositoryRoot, "go/protocol/operation_generated.go"),
} as const;
const policyOutputs = {
  typescript: resolve(typescriptRoot, "src/effective-policy-generated.ts"),
  swift: resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/EffectivePolicyV2Constants.swift",
  ),
  go: resolve(repositoryRoot, "go/protocol/generated.go"),
} as const;
const vectorOutputs = {
  golden: resolve(typescriptRoot, "vectors/homebrew-inventory-v1.json"),
  goldenV2: resolve(typescriptRoot, "vectors/homebrew-inventory-v2.json"),
  appObservation: resolve(typescriptRoot, "vectors/app-observation-receipts-v1.json"),
  appObservationV2: resolve(typescriptRoot, "vectors/app-observation-receipts-v2.json"),
  definitionFiles: resolve(typescriptRoot, "vectors/definition-files-v1.json"),
  scriptWork: resolve(typescriptRoot, "vectors/script-work-v1.json"),
  ubuntuSecurityUpdate: resolve(typescriptRoot, "vectors/ubuntu-security-update-v1.json"),
  companionNotices: resolve(typescriptRoot, "vectors/companion-notices-v1.json"),
  managedCatalogue: resolve(typescriptRoot, "vectors/managed-catalogue-v1.json"),
  managedCatalogueV2: resolve(typescriptRoot, "vectors/managed-catalogue-v2.json"),
  managedCatalogueV3: resolve(typescriptRoot, "vectors/managed-catalogue-v3.json"),
  managedCatalogueV4: resolve(typescriptRoot, "vectors/managed-catalogue-v4.json"),
  runtimeSurfaceStatus: resolve(typescriptRoot, "vectors/runtime-surface-status-v1.json"),
  runtimeSurfaceStatusInvalid: resolve(
    typescriptRoot,
    "vectors/runtime-surface-status-invalid-v1.json",
  ),
  dependencyPlan: resolve(typescriptRoot, "vectors/homebrew-dependency-plan-v1.json"),
  dependencyPlanV2: resolve(typescriptRoot, "vectors/homebrew-dependency-plan-v2.json"),
  dependencyPlanV3: resolve(typescriptRoot, "vectors/homebrew-dependency-plan-v3.json"),
  enrollmentCommitment: resolve(typescriptRoot, "vectors/device-enrollment-commitment-v1.json"),
  enrollmentRecord: resolve(typescriptRoot, "vectors/device-enrollment-record-v1.json"),
  enrollmentCommitmentV2: resolve(typescriptRoot, "vectors/device-enrollment-commitment-v2.json"),
  enrollmentSuccessors: resolve(typescriptRoot, "vectors/device-enrollment-successors.json"),
  containmentReport: resolve(typescriptRoot, "vectors/homebrew-containment-report-v1.json"),
  operationOffer: resolve(typescriptRoot, "vectors/operation-offer-v1.json"),
  commandResult: resolve(typescriptRoot, "vectors/command-result-v1.json"),
  commandResultInvalid: resolve(typescriptRoot, "vectors/command-result-invalid-v1.json"),
  operationOutputSummary: resolve(typescriptRoot, "vectors/operation-output-summary-v1.json"),
  endpointUpdate: resolve(typescriptRoot, "vectors/endpoint-update-v1.json"),
  endpointUpdateInvalid: resolve(typescriptRoot, "vectors/endpoint-update-invalid-v1.json"),
  endpointUpdatePackageSizeBoundaries: resolve(
    typescriptRoot,
    "vectors/endpoint-update-package-size-boundaries.v1.json",
  ),
  endpointUpdateValidityBoundaries: resolve(
    typescriptRoot,
    "vectors/endpoint-update-validity-boundaries.v1.json",
  ),
  deviceAuthentication: resolve(typescriptRoot, "vectors/device-authentication-v1.json"),
  deviceAuthenticationV2: resolve(typescriptRoot, "vectors/device-authentication-v2.json"),
  invalid: resolve(typescriptRoot, "vectors/invalid-manifest.json"),
  homebrewMirrorConfiguration: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-configuration-v1.json",
  ),
  homebrewMirrorConfigurationInvalid: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-configuration-invalid-v1.json",
  ),
  homebrewMirrorConfigurationDuplicate: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-configuration-duplicate-key.raw",
  ),
  homebrewMirrorAssignmentLifecycle: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-assignment-lifecycle-v1.json",
  ),
  homebrewMirrorAssignmentLifecycleInvalid: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-assignment-lifecycle-invalid-v1.json",
  ),
  homebrewMirrorAssignmentDuplicate: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-assignment-duplicate-key.raw",
  ),
  homebrewMirrorAssignmentNestedDuplicate: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-assignment-nested-duplicate-key.raw",
  ),
  homebrewMirrorAssignmentFractionalRevision: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-assignment-fractional-revision.raw",
  ),
  homebrewMirrorAssignmentExponentRevision: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-assignment-exponent-revision.raw",
  ),
  homebrewMirrorAssignmentSignedRevision: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-assignment-signed-revision.raw",
  ),
  homebrewMirrorArtefactAdmission: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-v1.json",
  ),
  homebrewMirrorArtefactAdmissionInvalid: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-invalid-v1.json",
  ),
  homebrewMirrorArtefactAdmissionDuplicate: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-duplicate-key.raw",
  ),
  homebrewMirrorArtefactAdmissionFractionalRevision: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-fractional-revision.raw",
  ),
  homebrewMirrorArtefactAdmissionNestedMember: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-nested-member.raw",
  ),
  homebrewMirrorArtefactOfferRequestLeadingZeroVersion: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
  ),
  homebrewMirrorArtefactAdmissionGrant: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-v1.json",
  ),
  homebrewMirrorArtefactAdmissionGrantInvalid: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-invalid-v1.json",
  ),
  homebrewMirrorArtefactAdmissionGrantDuplicate: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantFractionalTimestamp: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantExponentRevision: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantEscapedMember: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-escaped-member.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantNestedMember: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-nested-member.raw",
  ),
  homebrewMirrorArtefactAdmissionGrantLeadingZeroVersion: resolve(
    typescriptRoot,
    "vectors/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
  ),
  deviceAuthenticationInvalid: resolve(
    typescriptRoot,
    "vectors/device-authentication-invalid-v1.json",
  ),
  deviceAuthenticationV2Invalid: resolve(
    typescriptRoot,
    "vectors/device-authentication-invalid-v2.json",
  ),
  deviceAuthenticationDuplicate: resolve(typescriptRoot, "vectors/device-auth-duplicate-key.raw"),
  deviceEnrollmentSurrogate: resolve(
    typescriptRoot,
    "vectors/device-enrollment-unpaired-surrogate.raw",
  ),
  preauthorisedEnrolment: resolve(typescriptRoot, "vectors/preauthorised-enrolment-v2.json"),
  preauthorisedEnrolmentInvalid: resolve(
    typescriptRoot,
    "vectors/preauthorised-enrolment-invalid-v2.json",
  ),
  preauthorisedClaimProofProjection: resolve(
    typescriptRoot,
    "vectors/preauthorised-claim-proof-projection-v1.json",
  ),
  deviceLifecycle: resolve(typescriptRoot, "vectors/device-lifecycle-v1.json"),
  deviceLifecycleInvalid: resolve(typescriptRoot, "vectors/device-lifecycle-invalid-v1.json"),
  deviceLifecycleDuplicate: resolve(typescriptRoot, "vectors/device-lifecycle-duplicate-key.raw"),
  deviceLifecycleSurrogate: resolve(
    typescriptRoot,
    "vectors/device-lifecycle-unpaired-surrogate.raw",
  ),
  effectivePolicy: resolve(typescriptRoot, "vectors/effective-policy-v2.json"),
  effectivePolicyInvalid: resolve(typescriptRoot, "vectors/effective-policy-invalid-v2.json"),
  duplicate: resolve(typescriptRoot, "vectors/duplicate-content-key.raw"),
  surrogate: resolve(typescriptRoot, "vectors/unpaired-surrogate.raw"),
} as const;

function object(value: unknown, label: string): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`Unsupported protocol source at ${label}`);
  }
  return value as JsonObject;
}

function strings(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new Error(`Unsupported protocol source at ${label}`);
  }
  return value;
}

function propertyName(value: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(value) ? value : JSON.stringify(value);
}

function typescriptValue(value: unknown, indent = ""): string {
  if (typeof value !== "object" || value === null) return JSON.stringify(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    const arrayIndent = indent === "" ? "  " : indent;
    return `${arrayIndent}[\n${value
      .map((item) => `${arrayIndent}  ${typescriptValue(item, `${arrayIndent}  `)},`)
      .join("\n")}\n${arrayIndent}]`;
  }
  return `{\n${Object.entries(value)
    .map(
      ([key, child]) =>
        `${indent}  ${propertyName(key)}: ${typescriptValue(child, `${indent}  `)},`,
    )
    .join("\n")}\n${indent}}`;
}

function schemaType(
  schemaInput: unknown,
  definitions: JsonObject,
  referenceNames: Readonly<Record<string, string>>,
  indent = "",
): string {
  const schema = object(schemaInput, "schema node");
  if (typeof schema.$ref === "string") {
    if (schema.$ref.startsWith("#/$defs/")) {
      const name = schema.$ref.slice("#/$defs/".length);
      const generatedName = referenceNames[name];
      if (generatedName !== undefined) return generatedName;
      const referenced = definitions[name];
      if (referenced === undefined)
        throw new Error(`Unknown local schema reference ${schema.$ref}`);
      return schemaType(referenced, definitions, referenceNames, indent);
    }
    if (schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-content:v1") {
      return "HomebrewInventoryContentV1";
    }
    if (schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-content:v2") {
      return "HomebrewInventoryContentV2";
    }
    if (
      schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-content:v1#/$defs/formulaIdentity"
    ) {
      return "HomebrewInventoryFormulaIdentityV1";
    }
    if (schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-content:v1#/$defs/caskIdentity") {
      return "HomebrewInventoryCaskIdentityV1";
    }
    if (
      schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-content:v1#/$defs/version" ||
      schema.$ref ===
        "urn:brewmdm:protocol:homebrew-inventory-metadata:v1#/properties/collectedAt" ||
      schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-metadata:v1#/properties/agentVersion"
    ) {
      return "string";
    }
    if (
      schema.$ref === "urn:brewmdm:protocol:homebrew-inventory-metadata:v1#/$defs/sourceVersions"
    ) {
      return "HomebrewInventorySourceVersionsV1";
    }
    throw new Error(`Unsupported external schema reference ${schema.$ref}`);
  }
  if (Object.hasOwn(schema, "const")) return JSON.stringify(schema.const);
  if (Array.isArray(schema.allOf)) {
    if (schema.type === "object") {
      const { allOf: _ignored, ...base } = schema;
      return schemaType(base, definitions, referenceNames, indent);
    }
    return [
      ...new Set(schema.allOf.map((part) => schemaType(part, definitions, referenceNames, indent))),
    ].join(" & ");
  }
  if (schema.type === "object") {
    const properties = object(schema.properties, "object properties");
    const required = new Set(strings(schema.required, "object required"));
    const lines = Object.entries(properties).map(([name, property]) => {
      const optional = required.has(name) ? "" : "?";
      return `${indent}  readonly ${propertyName(name)}${optional}: ${schemaType(
        property,
        definitions,
        referenceNames,
        `${indent}  `,
      )};`;
    });
    return `{\n${lines.join("\n")}\n${indent}}`;
  }
  if (schema.type === "array") {
    const itemType = schemaType(schema.items, definitions, referenceNames, indent);
    return `readonly ${itemType.includes(" | ") ? `(${itemType})` : itemType}[]`;
  }
  if (Array.isArray(schema.type)) {
    return schema.type
      .map((type) => schemaType({ type }, definitions, referenceNames, indent))
      .join(" | ");
  }
  if (Array.isArray(schema.oneOf)) {
    return [
      ...new Set(schema.oneOf.map((part) => schemaType(part, definitions, referenceNames, indent))),
    ].join(" | ");
  }
  if (Array.isArray(schema.enum)) {
    return strings(schema.enum, "schema string enum")
      .map((value) => JSON.stringify(value))
      .join(" | ");
  }
  if (schema.type === "string") return "string";
  if (schema.type === "boolean") return "boolean";
  if (schema.type === "null") return "null";
  throw new Error(`Unsupported protocol schema construct: ${JSON.stringify(schema)}`);
}

type PolicyModelInput = {
  readonly schema: JsonObject;
  readonly typescriptRoot: string;
  readonly swiftRoot: string;
  readonly definitionNames?: Readonly<
    Record<string, { readonly typescript: string; readonly swift: string }>
  >;
  readonly propertyNames?: Readonly<
    Record<string, { readonly typescript: string; readonly swift: string }>
  >;
};

type PolicyModelOutput = { readonly typescript: string; readonly swift: string };

type PolicyModelRenderer = {
  readonly input: PolicyModelInput;
  readonly definitions: JsonObject;
  readonly definitionNames: Readonly<
    Record<string, { readonly typescript: string; readonly swift: string }>
  >;
  readonly renderedTypescript: Set<string>;
  readonly renderedSwift: Set<string>;
  readonly typescriptDeclarations: string[];
  readonly swiftDeclarations: string[];
};

function pascalCase(value: string): string {
  return value
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((part) => part[0]?.toUpperCase() + part.slice(1))
    .join("");
}

function swiftIdentifier(value: string): string {
  return /^(associatedtype|class|defer|deinit|enum|extension|func|import|init|let|operator|private|protocol|public|static|struct|subscript|typealias|var)$/.test(
    value,
  )
    ? `\`${value}\``
    : value;
}

function policyScalarType(
  schema: JsonObject,
  language: "typescript" | "swift",
): string | undefined {
  if (Object.hasOwn(schema, "const")) {
    const value = schema.const;
    if (language === "typescript") return JSON.stringify(value);
    if (typeof value === "string") return "String";
    if (typeof value === "boolean") return "Bool";
    if (typeof value === "number" && Number.isInteger(value)) {
      return value >= 0 && value <= 255 ? "UInt8" : "UInt64";
    }
    throw new Error(`Unsupported policy constant ${JSON.stringify(value)}`);
  }
  if (schema.type === "string") return language === "typescript" ? "string" : "String";
  if (schema.type === "integer") return language === "typescript" ? "number" : "UInt64";
  if (schema.type === "boolean") return language === "typescript" ? "boolean" : "Bool";
  return undefined;
}

function policyDefinitionNames(input: PolicyModelInput, definitions: JsonObject) {
  return Object.fromEntries(
    Object.keys(definitions).map((name) => [
      name,
      input.definitionNames?.[name] ?? {
        typescript: `${input.typescriptRoot}${pascalCase(name)}`,
        swift: `${input.swiftRoot}${pascalCase(name)}`,
      },
    ]),
  ) as Record<string, { readonly typescript: string; readonly swift: string }>;
}

function policyName(
  renderer: PolicyModelRenderer,
  pointer: string,
  fallback: { readonly typescript: string; readonly swift: string },
) {
  return renderer.input.propertyNames?.[pointer] ?? fallback;
}

function policyReferenceName(
  renderer: PolicyModelRenderer,
  reference: string,
  language: "typescript" | "swift",
): string {
  if (!reference.startsWith("#/$defs/")) {
    throw new Error(`Unsupported policy schema reference ${reference}`);
  }
  const name = reference.slice("#/$defs/".length);
  const definition = renderer.definitionNames[name];
  if (definition === undefined || renderer.definitions[name] === undefined) {
    throw new Error(`Unknown local policy schema reference ${reference}`);
  }
  return definition[language];
}

function typescriptPolicyType(
  renderer: PolicyModelRenderer,
  schemaInput: unknown,
  name: string,
  pointer: string,
): string {
  const schema = object(schemaInput, `policy schema at ${pointer}`);
  if (Array.isArray(schema.oneOf) && schema.oneOf.length === 2) {
    const nullable = schema.oneOf.find(
      (candidate) => object(candidate, `policy nullable at ${pointer}`).type === "null",
    );
    const value = schema.oneOf.find(
      (candidate) => object(candidate, `policy nullable at ${pointer}`).type !== "null",
    );
    if (nullable !== undefined && value !== undefined) {
      return `${typescriptPolicyType(renderer, value, name, `${pointer}/oneOf`)} | null`;
    }
  }
  if (typeof schema.$ref === "string")
    return policyReferenceName(renderer, schema.$ref, "typescript");
  const scalar = policyScalarType(schema, "typescript");
  if (scalar !== undefined) return scalar;
  if (Array.isArray(schema.enum)) {
    if (!renderer.renderedTypescript.has(name)) {
      renderer.renderedTypescript.add(name);
      renderer.typescriptDeclarations.push(
        `export type ${name} = ${schema.enum.map((value) => JSON.stringify(value)).join(" | ")};`,
      );
    }
    return name;
  }
  if (schema.type === "array") {
    if (schema.items === undefined) throw new Error(`Unsupported policy array at ${pointer}`);
    const item = typescriptPolicyType(renderer, schema.items, `${name}Item`, `${pointer}/items`);
    return `readonly ${item.includes(" | ") ? `(${item})` : item}[]`;
  }
  if (schema.type === "object") {
    renderTypescriptPolicyObject(renderer, schema, name, pointer);
    return name;
  }
  throw new Error(`Unsupported policy schema construct at ${pointer}: ${JSON.stringify(schema)}`);
}

function renderTypescriptPolicyObject(
  renderer: PolicyModelRenderer,
  schema: JsonObject,
  name: string,
  pointer: string,
): void {
  if (renderer.renderedTypescript.has(name)) return;
  if (schema.additionalProperties !== false) {
    throw new Error(`Unsupported open policy object at ${pointer}`);
  }
  renderer.renderedTypescript.add(name);
  const properties = object(schema.properties, `policy object properties at ${pointer}`);
  const required = new Set(
    schema.required === undefined ? [] : strings(schema.required, `policy required at ${pointer}`),
  );
  const fields = Object.entries(properties).map(([property, child]) => {
    const childName = policyName(renderer, `${pointer}/properties/${property}`, {
      typescript: `${name}${pascalCase(property)}`,
      swift: "",
    }).typescript;
    const optional = required.has(property) ? "" : "?";
    return `  readonly ${propertyName(property)}${optional}: ${typescriptPolicyType(renderer, child, childName, `${pointer}/properties/${property}`)};`;
  });
  renderer.typescriptDeclarations.push(`export interface ${name} {\n${fields.join("\n")}\n}`);
}

function swiftEnumCase(value: string, index: number): string {
  const candidate = value.replace(/[^A-Za-z0-9_]/g, "_");
  const startsValid = /^[A-Za-z_]/.test(candidate);
  return swiftIdentifier(startsValid ? candidate : `value${index}`);
}

function swiftPolicyType(
  renderer: PolicyModelRenderer,
  schemaInput: unknown,
  name: string,
  pointer: string,
): string {
  const schema = object(schemaInput, `policy schema at ${pointer}`);
  if (Array.isArray(schema.oneOf) && schema.oneOf.length === 2) {
    const nullable = schema.oneOf.find(
      (candidate) => object(candidate, `policy nullable at ${pointer}`).type === "null",
    );
    const value = schema.oneOf.find(
      (candidate) => object(candidate, `policy nullable at ${pointer}`).type !== "null",
    );
    if (nullable !== undefined && value !== undefined) {
      return `${swiftPolicyType(renderer, value, name, `${pointer}/oneOf`)}?`;
    }
  }
  if (typeof schema.$ref === "string") return policyReferenceName(renderer, schema.$ref, "swift");
  const scalar = policyScalarType(schema, "swift");
  if (scalar !== undefined) return scalar;
  if (Array.isArray(schema.enum)) {
    renderSwiftPolicyEnum(renderer, schema.enum, name, pointer);
    return name;
  }
  if (schema.type === "array") {
    if (schema.items === undefined) throw new Error(`Unsupported policy array at ${pointer}`);
    return `[${swiftPolicyType(renderer, schema.items, `${name}Item`, `${pointer}/items`)}]`;
  }
  if (schema.type === "object") {
    renderSwiftPolicyObject(renderer, schema, name, pointer);
    return name;
  }
  throw new Error(`Unsupported policy schema construct at ${pointer}: ${JSON.stringify(schema)}`);
}

function renderSwiftPolicyEnum(
  renderer: PolicyModelRenderer,
  values: unknown[],
  name: string,
  pointer: string,
): void {
  if (renderer.renderedSwift.has(name)) return;
  if (!values.every((value) => typeof value === "string")) {
    throw new Error(`Unsupported non-string policy enum at ${pointer}`);
  }
  renderer.renderedSwift.add(name);
  const cases = values
    .map((value, index) => `  case ${swiftEnumCase(value, index)} = ${JSON.stringify(value)}`)
    .join("\n");
  renderer.swiftDeclarations.push(
    `public enum ${name}: String, Codable, Equatable, Sendable {\n${cases}\n}`,
  );
}

function renderSwiftPolicyObject(
  renderer: PolicyModelRenderer,
  schema: JsonObject,
  name: string,
  pointer: string,
): void {
  if (renderer.renderedSwift.has(name)) return;
  if (schema.additionalProperties !== false) {
    throw new Error(`Unsupported open policy object at ${pointer}`);
  }
  renderer.renderedSwift.add(name);
  const properties = object(schema.properties, `policy object properties at ${pointer}`);
  const required = new Set(
    schema.required === undefined ? [] : strings(schema.required, `policy required at ${pointer}`),
  );
  const fields = Object.entries(properties).map(([property, child]) => {
    const childName = policyName(renderer, `${pointer}/properties/${property}`, {
      typescript: "",
      swift: `${name}${pascalCase(property)}`,
    }).swift;
    const type = swiftPolicyType(renderer, child, childName, `${pointer}/properties/${property}`);
    return {
      property,
      identifier: swiftIdentifier(property),
      type: required.has(property) ? type : `${type}?`,
      isRequired: required.has(property),
      child,
    };
  });
  const fieldLines = fields
    .map(({ identifier, type }) => `  public var ${identifier}: ${type}`)
    .join("\n");
  const parameters = fields
    .map(({ property, identifier, type, isRequired, child }) => {
      const constant = object(child, `policy property at ${pointer}/properties/${property}`).const;
      const defaultValue =
        constant !== undefined ? ` = ${JSON.stringify(constant)}` : isRequired ? "" : " = nil";
      return `    ${identifier}: ${type}${defaultValue}`;
    })
    .join(",\n");
  const assignments = fields
    .map(({ identifier }) => `    self.${identifier} = ${identifier}`)
    .join("\n");
  const codingCases = fields
    .map(({ property, identifier }) => `    case ${identifier} = ${JSON.stringify(property)}`)
    .join("\n");
  renderer.swiftDeclarations.push(`public struct ${name}: Codable, Equatable, Sendable {
${fieldLines}

  public init(
${parameters}
  ) {
${assignments}
  }

  private enum CodingKeys: String, CodingKey {
${codingCases}
  }
}`);
}

/** Renders only the model surface; signing, framing, and evaluation remain handwritten. */
export function renderPolicyModels(inputs: readonly PolicyModelInput[]): PolicyModelOutput {
  const typescriptDeclarations: string[] = [];
  const swiftDeclarations: string[] = [];
  for (const input of inputs) {
    const definitions = object(input.schema.$defs ?? {}, `${input.typescriptRoot} $defs`);
    const renderer: PolicyModelRenderer = {
      input,
      definitions,
      definitionNames: policyDefinitionNames(input, definitions),
      renderedTypescript: new Set(),
      renderedSwift: new Set(),
      typescriptDeclarations,
      swiftDeclarations,
    };
    for (const [definition, schema] of Object.entries(definitions)) {
      const names = renderer.definitionNames[definition];
      if (names === undefined) throw new Error(`Missing policy definition name ${definition}`);
      const typescriptType = typescriptPolicyType(
        renderer,
        schema,
        names.typescript,
        `#/$defs/${definition}`,
      );
      if (typescriptType !== names.typescript) {
        typescriptDeclarations.push(`export type ${names.typescript} = ${typescriptType};`);
      }
      const swiftType = swiftPolicyType(renderer, schema, names.swift, `#/$defs/${definition}`);
      if (swiftType !== names.swift) {
        swiftDeclarations.push(`public typealias ${names.swift} = ${swiftType}`);
      }
    }
    const typescriptRoot = typescriptPolicyType(renderer, input.schema, input.typescriptRoot, "#");
    if (typescriptRoot !== input.typescriptRoot) {
      typescriptDeclarations.push(`export type ${input.typescriptRoot} = ${typescriptRoot};`);
    }
    const swiftRoot = swiftPolicyType(renderer, input.schema, input.swiftRoot, "#");
    if (swiftRoot !== input.swiftRoot) {
      swiftDeclarations.push(`public typealias ${input.swiftRoot} = ${swiftRoot}`);
    }
  }
  return {
    typescript: `${typescriptDeclarations.join("\n\n")}\n`,
    swift: `${swiftDeclarations.join("\n\n")}\n`,
  };
}

type GoPolicyModelInput = {
  readonly schema: JsonObject;
  readonly root: string;
  readonly definitionNames?: Readonly<Record<string, string>>;
  readonly propertyNames?: Readonly<Record<string, string>>;
};

type GoPolicyRenderer = {
  readonly input: GoPolicyModelInput;
  readonly definitions: JsonObject;
  readonly definitionNames: Readonly<Record<string, string>>;
  readonly rendered: Set<string>;
  readonly declarations: string[];
};

type PolicyGoSourceInput = {
  readonly limits: JsonObject;
  readonly effectivePolicy: JsonObject;
  readonly trustBootstrap: JsonObject;
  readonly trustTransition: JsonObject;
};

type PolicySchemaName = "effectivePolicy" | "trustBootstrap" | "trustTransition";

type PolicyPatternSpec = {
  readonly schema: PolicySchemaName;
  readonly path: readonly string[];
  readonly name: string;
};

type PolicyConstraintSpec = PolicyPatternSpec & {
  readonly keyword: "maximum" | "maxItems" | "maxLength";
  readonly limit: string;
};

const policyPatternSpecs: readonly PolicyPatternSpec[] = [
  { schema: "effectivePolicy", path: ["$defs", "uuid"], name: "effectivePolicyUuid" },
  {
    schema: "effectivePolicy",
    path: ["$defs", "base64url32"],
    name: "effectivePolicyBase64url32",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "p1363Signature"],
    name: "effectivePolicyP1363Signature",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "packageIdentity"],
    name: "effectivePolicyPackageIdentity",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "spdxLicenceIdentifier"],
    name: "effectivePolicySpdxLicenceIdentifier",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "tapIdentity"],
    name: "effectivePolicyTapIdentity",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "administratorContactEmail"],
    name: "effectivePolicyAdministratorContactEmail",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafetyBlockingProcess", "properties", "value"],
    name: "effectivePolicyUpgradeSafetyBlockingProcessIdentifier",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafety", "properties", "quietHours", "properties", "timeZone"],
    name: "effectivePolicyUpgradeSafetyTimeZone",
  },
  { schema: "trustBootstrap", path: ["$defs", "uuid"], name: "policyTrustBootstrapUuid" },
  {
    schema: "trustBootstrap",
    path: ["$defs", "base64url32"],
    name: "policyTrustBootstrapBase64url32",
  },
  {
    schema: "trustBootstrap",
    path: ["$defs", "p256PublicKey"],
    name: "policyTrustBootstrapP256PublicKey",
  },
  {
    schema: "trustBootstrap",
    path: ["$defs", "p1363Signature"],
    name: "policyTrustBootstrapP1363Signature",
  },
  {
    schema: "trustBootstrap",
    path: ["$defs", "canonicalOrigin"],
    name: "policyTrustBootstrapCanonicalOrigin",
  },
  { schema: "trustTransition", path: ["$defs", "uuid"], name: "policyTrustTransitionUuid" },
  {
    schema: "trustTransition",
    path: ["$defs", "base64url32"],
    name: "policyTrustTransitionBase64url32",
  },
  {
    schema: "trustTransition",
    path: ["$defs", "p256PublicKey"],
    name: "policyTrustTransitionP256PublicKey",
  },
  {
    schema: "trustTransition",
    path: ["$defs", "p1363Signature"],
    name: "policyTrustTransitionP1363Signature",
  },
];

const policyConstraintSpecs: readonly PolicyConstraintSpec[] = [
  {
    schema: "effectivePolicy",
    path: ["properties", "canonicalPayloadLength"],
    name: "effectivePolicyCanonicalPayloadLengthMaximum",
    keyword: "maximum",
    limit: "canonicalPayloadBytes",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "safeInteger"],
    name: "effectivePolicySafeIntegerMaximum",
    keyword: "maximum",
    limit: "maximumSafeInteger",
  },
  {
    schema: "effectivePolicy",
    path: ["properties", "signatures"],
    name: "effectivePolicySignaturesMaxItems",
    keyword: "maxItems",
    limit: "maximumSignatures",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "packageIdentity"],
    name: "effectivePolicyPackageIdentityMaxLength",
    keyword: "maxLength",
    limit: "packageIdentityUTF8Bytes",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "policySection", "properties", "allowed"],
    name: "effectivePolicyAllowedMaxItems",
    keyword: "maxItems",
    limit: "policySectionEntries",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "policySection", "properties", "required"],
    name: "effectivePolicyRequiredMaxItems",
    keyword: "maxItems",
    limit: "policySectionEntries",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "policySection", "properties", "prohibited"],
    name: "effectivePolicyProhibitedMaxItems",
    keyword: "maxItems",
    limit: "policySectionEntries",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "policySection", "allOf", "0", "then", "properties", "allowed"],
    name: "effectivePolicyOpenAdmissionAllowedMaxItems",
    keyword: "maxItems",
    limit: "openAdmissionAllowedEntries",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "spdxLicenceIdentifier"],
    name: "effectivePolicyForbiddenLicenceIdentifierMaxLength",
    keyword: "maxLength",
    limit: "forbiddenLicenceIdentifierUTF8Bytes",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "tapIdentity"],
    name: "effectivePolicyAllowedTapMaxLength",
    keyword: "maxLength",
    limit: "allowedTapUTF8Bytes",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "payload", "properties", "forbiddenLicences"],
    name: "effectivePolicyForbiddenLicencesMaxItems",
    keyword: "maxItems",
    limit: "forbiddenLicenceEntries",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "payload", "properties", "forbiddenPackages"],
    name: "effectivePolicyForbiddenPackagesMaxItems",
    keyword: "maxItems",
    limit: "forbiddenPackageEntries",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "payload", "properties", "allowedTaps"],
    name: "effectivePolicyAllowedTapsMaxItems",
    keyword: "maxItems",
    limit: "allowedTapsEntries",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "administratorContactEmail"],
    name: "effectivePolicyAdministratorContactEmailMaxLength",
    keyword: "maxLength",
    limit: "administratorContactEmailUTF8Bytes",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafetyBlockingProcess", "properties", "value"],
    name: "effectivePolicyUpgradeSafetyBlockingProcessIdentifierMaxLength",
    keyword: "maxLength",
    limit: "blockingProcessIdentifierUtf8Bytes",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafetyPackage", "properties", "targetVersion"],
    name: "effectivePolicyUpgradeSafetyTargetVersionMaxLength",
    keyword: "maxLength",
    limit: "upgradeSafetyTargetVersionUtf8Bytes",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafetyPackage", "properties", "blockingProcesses"],
    name: "effectivePolicyUpgradeSafetyBlockingProcessesMaxItems",
    keyword: "maxItems",
    limit: "blockingProcessIdentifiersPerPackage",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafety", "properties", "quietHours", "properties", "startMinute"],
    name: "effectivePolicyUpgradeSafetyStartMinuteMaximum",
    keyword: "maximum",
    limit: "upgradeSafetyMinuteOfDayMaximum",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafety", "properties", "quietHours", "properties", "endMinute"],
    name: "effectivePolicyUpgradeSafetyEndMinuteMaximum",
    keyword: "maximum",
    limit: "upgradeSafetyMinuteOfDayMaximum",
  },
  {
    schema: "effectivePolicy",
    path: ["$defs", "upgradeSafety", "properties", "packages"],
    name: "effectivePolicyUpgradeSafetyPackagesMaxItems",
    keyword: "maxItems",
    limit: "upgradeSafetyPackageEntries",
  },
  {
    schema: "trustBootstrap",
    path: ["$defs", "safeInteger"],
    name: "policyTrustBootstrapSafeIntegerMaximum",
    keyword: "maximum",
    limit: "maximumSafeInteger",
  },
  {
    schema: "trustBootstrap",
    path: ["$defs", "canonicalOrigin"],
    name: "policyTrustBootstrapCanonicalOriginMaxLength",
    keyword: "maxLength",
    limit: "canonicalOriginUtf8Bytes",
  },
  {
    schema: "trustTransition",
    path: ["$defs", "safeInteger"],
    name: "policyTrustTransitionSafeIntegerMaximum",
    keyword: "maximum",
    limit: "maximumSafeInteger",
  },
];

function policySchema(input: PolicyGoSourceInput, name: PolicySchemaName): JsonObject {
  return input[name];
}

function policySchemaNode(schema: JsonObject, path: readonly string[]): JsonObject {
  let value: unknown = schema;
  for (const segment of path) {
    if (Array.isArray(value)) {
      const index = Number(segment);
      if (!Number.isSafeInteger(index) || value[index] === undefined) {
        throw new Error(`Unknown policy schema path ${path.join("/")}`);
      }
      value = value[index];
      continue;
    }
    value = object(value, `policy schema path ${path.join("/")}`)[segment];
    if (value === undefined) throw new Error(`Unknown policy schema path ${path.join("/")}`);
  }
  return object(value, `policy schema path ${path.join("/")}`);
}

function policySchemaKeywordPaths(
  value: unknown,
  keyword: "maximum" | "maxItems" | "maxLength" | "pattern",
  path: readonly string[] = [],
): readonly string[] {
  if (Array.isArray(value)) {
    return value.flatMap((child, index) =>
      policySchemaKeywordPaths(child, keyword, [...path, String(index)]),
    );
  }
  if (typeof value !== "object" || value === null) return [];
  const objectValue = value as JsonObject;
  const found = Object.hasOwn(objectValue, keyword) ? [path.join("/")] : [];
  return [
    ...found,
    ...Object.entries(objectValue).flatMap(([key, child]) =>
      policySchemaKeywordPaths(child, keyword, [...path, key]),
    ),
  ];
}

function assertPolicySchemaCoverage(
  input: PolicyGoSourceInput,
  keyword: "maximum" | "maxItems" | "maxLength" | "pattern",
  specs: readonly {
    readonly schema: PolicySchemaName;
    readonly path: readonly string[];
    readonly keyword?: string;
  }[],
): void {
  for (const schemaName of ["effectivePolicy", "trustBootstrap", "trustTransition"] as const) {
    const actual = new Set(policySchemaKeywordPaths(policySchema(input, schemaName), keyword));
    const expected = new Set(
      specs
        .filter(
          (spec) =>
            spec.schema === schemaName && (spec.keyword === undefined || spec.keyword === keyword),
        )
        .map((spec) => spec.path.join("/")),
    );
    if (actual.size !== expected.size || [...actual].some((path) => !expected.has(path))) {
      throw new Error(`Policy schema ${keyword} coverage is not generated for ${schemaName}`);
    }
  }
}

function swiftStaticString(name: string, value: string): string {
  const declaration = `  public static let ${name} = ${JSON.stringify(value)}`;
  return declaration.length <= 100
    ? declaration
    : `  public static let ${name} =\n    ${JSON.stringify(value)}`;
}

function swiftStaticLimit(name: string, limit: string): string {
  const declaration = `  public static let ${name} = EffectivePolicyV2Generated.${limit}`;
  return declaration.length <= 100
    ? declaration
    : `  public static let ${name} = EffectivePolicyV2Generated\n    .${limit}`;
}

/** Renders schema-authored patterns and limit-backed collection/string constraints. */
export function renderPolicySchemaBindings(
  input: PolicyGoSourceInput,
  options: { readonly verifySchemaLimitDrift?: boolean } = {},
): {
  readonly typescript: string;
  readonly swift: string;
  readonly go: string;
} {
  assertPolicySchemaCoverage(input, "pattern", policyPatternSpecs);
  for (const keyword of ["maximum", "maxItems", "maxLength"] as const) {
    assertPolicySchemaCoverage(input, keyword, policyConstraintSpecs);
  }
  const patterns = policyPatternSpecs.map((spec) => {
    const pattern = policySchemaNode(policySchema(input, spec.schema), spec.path).pattern;
    if (typeof pattern !== "string") {
      throw new Error(`Missing policy schema pattern at ${spec.schema}/${spec.path.join("/")}`);
    }
    return { ...spec, pattern };
  });
  const constraints = policyConstraintSpecs.map((spec) => {
    const value = policySchemaNode(policySchema(input, spec.schema), spec.path)[spec.keyword];
    const limit = input.limits[spec.limit];
    if (
      options.verifySchemaLimitDrift !== false &&
      (typeof value !== "number" || typeof limit !== "number" || value !== limit)
    ) {
      throw new Error(
        `Policy schema ${spec.schema}/${spec.path.join("/")}/${spec.keyword} must match effective-policy-limits.v1.json ${spec.limit}`,
      );
    }
    return spec;
  });
  const typescriptPatterns = patterns
    .map(({ name, pattern }) => `  ${name}: ${JSON.stringify(pattern)},`)
    .join("\n");
  const typescriptConstraints = constraints
    .map(({ name, limit }) => `  ${name}: effectivePolicyProtocolLimitsV2.${limit},`)
    .join("\n");
  const swiftPatterns = patterns
    .map(({ name, pattern }) => swiftStaticString(`${name}Pattern`, pattern))
    .join("\n");
  const swiftConstraints = constraints
    .map(({ name, limit }) => swiftStaticLimit(name, limit))
    .join("\n");
  const goPatterns = patterns
    .map(({ name, pattern }) => `\t${name}Pattern string = ${JSON.stringify(pattern)}`)
    .join("\n");
  const limitNames = new Map(
    policyLimitConstants(input.limits).map(({ name, value }) => [name, value]),
  );
  const goConstraints = constraints
    .map(({ name, limit }) => {
      const generatedLimit = policyLimitConstants(input.limits).find(({ name: generatedName }) =>
        generatedName.endsWith(goExportName(pascalCase(limit))),
      );
      if (generatedLimit === undefined || !limitNames.has(generatedLimit.name)) {
        throw new Error(`Missing generated Go policy limit ${limit}`);
      }
      return `\t${name} = ${generatedLimit.name}`;
    })
    .join("\n");
  return {
    typescript: `export const effectivePolicyProtocolSchemaPatternsV2 = Object.freeze({\n${typescriptPatterns}\n} as const);\n\nexport const effectivePolicyProtocolSchemaConstraintsV2 = Object.freeze({\n${typescriptConstraints}\n} as const);`,
    swift: `public enum EffectivePolicyV2SchemaV2 {\n${swiftPatterns}\n${swiftConstraints}\n}`,
    go: `${goPatterns}\n${goConstraints}`,
  };
}

function goExportName(value: string): string {
  const name = `${value[0]?.toUpperCase() ?? ""}${value.slice(1)}`;
  return name
    .replace(/Id(?=$|[A-Z])/g, "ID")
    .replace(/Sha256(?=$|[A-Z])/g, "SHA256")
    .replace(/Utf8(?=$|[A-Z])/g, "UTF8")
    .replace(/Url(?=$|[A-Z])/g, "URL");
}

function goPolicyScalarType(schema: JsonObject): string | undefined {
  if (Object.hasOwn(schema, "const")) {
    const value = schema.const;
    if (typeof value === "string") return "string";
    if (typeof value === "boolean") return "bool";
    if (typeof value === "number" && Number.isInteger(value)) {
      return value >= 0 && value <= 255 ? "uint8" : "uint64";
    }
    throw new Error(`Unsupported Go policy constant ${JSON.stringify(value)}`);
  }
  if (schema.type === "string") return "string";
  if (schema.type === "integer") return "uint64";
  if (schema.type === "boolean") return "bool";
  return undefined;
}

function goPolicyDefinitionNames(input: GoPolicyModelInput, definitions: JsonObject) {
  return Object.fromEntries(
    Object.keys(definitions).map((name) => [
      name,
      input.definitionNames?.[name] ?? `${input.root}${pascalCase(name)}`,
    ]),
  ) as Record<string, string>;
}

function goPolicyObjectName(renderer: GoPolicyRenderer, pointer: string, fallback: string): string {
  return renderer.input.propertyNames?.[pointer] ?? fallback;
}

function goPolicyRefType(renderer: GoPolicyRenderer, reference: string, pointer: string): string {
  if (!reference.startsWith("#/$defs/")) {
    throw new Error(`Unsupported Go policy schema reference ${reference}`);
  }
  const definitionName = reference.slice("#/$defs/".length);
  const definition = renderer.definitions[definitionName];
  const generatedName = renderer.definitionNames[definitionName];
  if (definition === undefined || generatedName === undefined) {
    throw new Error(`Unknown local Go policy schema reference ${reference}`);
  }
  const schema = object(definition, `Go policy definition at ${pointer}`);
  if (schema.type === "object" || Array.isArray(schema.enum)) return generatedName;
  return goPolicyType(renderer, schema, generatedName, `#/$defs/${definitionName}`);
}

function goPolicyType(
  renderer: GoPolicyRenderer,
  schemaInput: unknown,
  name: string,
  pointer: string,
): string {
  const schema = object(schemaInput, `Go policy schema at ${pointer}`);
  if (Array.isArray(schema.oneOf) && schema.oneOf.length === 2) {
    const nullable = schema.oneOf.find(
      (candidate) => object(candidate, `Go policy nullable at ${pointer}`).type === "null",
    );
    const value = schema.oneOf.find(
      (candidate) => object(candidate, `Go policy nullable at ${pointer}`).type !== "null",
    );
    if (nullable !== undefined && value !== undefined) {
      return `*${goPolicyType(renderer, value, name, `${pointer}/oneOf`)}`;
    }
  }
  if (typeof schema.$ref === "string") return goPolicyRefType(renderer, schema.$ref, pointer);
  const scalar = goPolicyScalarType(schema);
  if (scalar !== undefined) return scalar;
  if (Array.isArray(schema.enum)) {
    renderGoPolicyEnum(renderer, schema.enum, name, pointer);
    return name;
  }
  if (schema.type === "array") {
    if (schema.items === undefined) throw new Error(`Unsupported Go policy array at ${pointer}`);
    return `[]${goPolicyType(renderer, schema.items, `${name}Item`, `${pointer}/items`)}`;
  }
  if (schema.type === "object") {
    renderGoPolicyObject(renderer, schema, name, pointer);
    return name;
  }
  throw new Error(
    `Unsupported Go policy schema construct at ${pointer}: ${JSON.stringify(schema)}`,
  );
}

function renderGoPolicyEnum(
  renderer: GoPolicyRenderer,
  values: unknown[],
  name: string,
  pointer: string,
): void {
  if (renderer.rendered.has(name)) return;
  if (!values.every((value) => typeof value === "string")) {
    throw new Error(`Unsupported non-string Go policy enum at ${pointer}`);
  }
  renderer.rendered.add(name);
  const valuesSource = values
    .map(
      (value) => `\t${name}${goExportName(pascalCase(value))} ${name} = ${JSON.stringify(value)}`,
    )
    .join("\n");
  renderer.declarations.push(`type ${name} string\n\nconst (\n${valuesSource}\n)`);
}

function renderGoPolicyObject(
  renderer: GoPolicyRenderer,
  schema: JsonObject,
  name: string,
  pointer: string,
): void {
  if (renderer.rendered.has(name)) return;
  if (schema.additionalProperties !== false) {
    throw new Error(`Unsupported open Go policy object at ${pointer}`);
  }
  renderer.rendered.add(name);
  const properties = object(schema.properties, `Go policy object properties at ${pointer}`);
  const required = new Set(
    schema.required === undefined
      ? []
      : strings(schema.required, `Go policy required at ${pointer}`),
  );
  const fields = Object.entries(properties).map(([property, child]) => {
    const childName = goPolicyObjectName(
      renderer,
      `${pointer}/properties/${property}`,
      `${name}${pascalCase(property)}`,
    );
    const type = goPolicyType(renderer, child, childName, `${pointer}/properties/${property}`);
    const isRequired = required.has(property);
    return `\t${goExportName(property)} ${isRequired ? type : `*${type}`} \`json:${JSON.stringify(
      `${property}${isRequired ? "" : ",omitempty"}`,
    )}\``;
  });
  renderer.declarations.push(`type ${name} struct {\n${fields.join("\n")}\n}`);
}

export function renderPolicyGoModels(inputs: readonly GoPolicyModelInput[]): string {
  const declarations: string[] = [];
  for (const input of inputs) {
    const definitions = object(input.schema.$defs ?? {}, `${input.root} $defs`);
    const renderer: GoPolicyRenderer = {
      input,
      definitions,
      definitionNames: goPolicyDefinitionNames(input, definitions),
      rendered: new Set(),
      declarations,
    };
    for (const [definition, schema] of Object.entries(definitions)) {
      const name = renderer.definitionNames[definition];
      if (name === undefined) throw new Error(`Missing Go policy definition name ${definition}`);
      const type = goPolicyType(renderer, schema, name, `#/$defs/${definition}`);
      if (type !== name) continue;
    }
    const root = goPolicyType(renderer, input.schema, input.root, "#");
    if (root !== input.root) throw new Error(`Go policy root ${input.root} must be an object`);
  }
  return `${declarations.join("\n\n")}\n`;
}

function goConstantType(value: unknown): string {
  if (typeof value === "string") return "string";
  if (typeof value === "boolean") return "bool";
  if (typeof value === "number" && Number.isInteger(value)) {
    return value >= 0 && value <= 255 ? "uint8" : "uint64";
  }
  throw new Error(`Unsupported Go policy constant ${JSON.stringify(value)}`);
}

function goConstantDeclaration(name: string, value: unknown): string {
  const type = name.endsWith("Frames") ? "int" : goConstantType(value);
  return `\t${name} ${type} = ${JSON.stringify(value)}`;
}

function schemaConstants(
  schema: JsonObject,
  prefix: string,
  pointer = "#",
): readonly { readonly name: string; readonly value: unknown }[] {
  const declarations: { name: string; value: unknown }[] = [];
  const visit = (nodeInput: unknown, path: string): void => {
    const node = object(nodeInput, `Go policy constant at ${path}`);
    if (Object.hasOwn(node, "const")) {
      const suffix = path
        .replace(/^#\/?/, "")
        .split("/")
        .filter((part) => part !== "properties" && part !== "$defs")
        .map(pascalCase)
        .join("");
      declarations.push({ name: `${prefix}${goExportName(suffix)}V2`, value: node.const });
    }
    if (node.properties !== undefined) {
      for (const [property, child] of Object.entries(
        object(node.properties, `${path}/properties`),
      )) {
        visit(child, `${path}/properties/${property}`);
      }
    }
    if (node.$defs !== undefined) {
      for (const [definition, child] of Object.entries(object(node.$defs, `${path}/$defs`))) {
        visit(child, `${path}/$defs/${definition}`);
      }
    }
  };
  visit(schema, pointer);
  return declarations;
}

function policyLimitConstants(
  limits: JsonObject,
): readonly { readonly name: string; readonly value: unknown }[] {
  return Object.entries(limits).map(([name, value]) => {
    if (typeof value !== "number") throw new Error(`Unsupported Go policy limit ${name}`);
    const generatedName =
      name === "effectivePolicySignedFrames"
        ? "effectivePolicySignedFrames"
        : name === "trustBootstrapSignedFrames"
          ? "trustBootstrapSignedFrames"
          : name === "trustTransitionRootSignedFrames"
            ? "trustTransitionRootSignedFrames"
            : name === "trustTransitionNewKeyProofFrames"
              ? "trustTransitionNewKeyProofFrames"
              : `effectivePolicy${goExportName(pascalCase(name))}`;
    return { name: generatedName, value };
  });
}

function swiftIntegerLiteral(value: number): string {
  return value.toString().replace(/\B(?=(\d{3})+(?!\d))/g, "_");
}

/** Renders the shared policy-limit bindings used by every generated language surface. */
export function renderPolicyLimitBindings(limits: JsonObject): {
  readonly typescript: string;
  readonly swift: string;
  readonly go: string;
} {
  const numericLimits = Object.entries(limits);
  for (const [name, value] of numericLimits) {
    if (typeof value !== "number") throw new Error(`Unsupported policy limit ${name}`);
  }
  const swiftLimits = numericLimits
    .map(([name, value]) =>
      name === "maximumSafeInteger"
        ? `  public static let ${name}: UInt64 = ${swiftIntegerLiteral(value as number)}`
        : `  public static let ${name} = ${swiftIntegerLiteral(value as number)}`,
    )
    .join("\n");
  const goLimits = policyLimitConstants(limits)
    .map(({ name, value }) => goConstantDeclaration(name, value))
    .join("\n");
  return {
    typescript: `export const effectivePolicyProtocolLimitsV2 = Object.freeze({ ...${typescriptValue(limits)} } as const);`,
    swift: `public enum EffectivePolicyV2Generated {\n${swiftLimits}\n}`,
    go: goLimits,
  };
}

/** Renders browser-auth admission limits from the dedicated language-neutral source. */
export function renderBrowserAuthLimitBindings(limits: JsonObject): {
  readonly typescript: string;
  readonly swift: string;
  readonly go: string;
} {
  const entries = Object.entries(limits);
  for (const [, value] of entries) {
    if (typeof value !== "number") throw new Error("Unsupported browser-auth limit");
  }
  const typescript = `// Generated by typescript/scripts/generate.mts. Do not edit.\nexport const browserAuthLimitsV1 = Object.freeze(${typescriptValue(limits)} as const);\n`;
  const swift = `// Generated by typescript/scripts/generate.mts. Do not edit.\nimport Foundation\n\npublic enum BrowserAuthLimitsV1 {\n${entries
    .map(([name, value]) => `  public static let ${name} = ${swiftIntegerLiteral(value as number)}`)
    .join("\n")}\n}\n`;
  const go = `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n\npackage browserauth\n\nconst (\n${entries
    .map(([name, value]) => `\tBrowserAuth${goExportName(pascalCase(name))} uint64 = ${value}`)
    .join("\n")}\n)\n`;
  return { typescript, swift, go };
}

/** Renders the server-only device admission limits from their language-neutral source. */
export function renderDeviceAdmissionLimitBindings(limits: JsonObject): { readonly go: string } {
  const entries = Object.entries(limits);
  for (const [, value] of entries) {
    if (typeof value !== "number") throw new Error("Unsupported device-admission limit");
  }
  return {
    go: `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n\npackage deviceadmission\n\nconst (\n${entries
      .map(
        ([name, value]) => `\tDeviceAdmission${goExportName(pascalCase(name))} uint64 = ${value}`,
      )
      .join("\n")}\n)\n`,
  };
}

/** Renders Wave 4 auth limits from one language-neutral JSON source. */
export function renderWave4AuthLimitBindings(
  limits: JsonObject,
  names: {
    readonly typescript: string;
    readonly swift: string;
    readonly go: string;
    readonly goPackage?: string;
  },
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  const entries = Object.entries(limits);
  const scalarEntries: [string, number][] = [];
  const arrayEntries: [string, number[]][] = [];
  for (const [, value] of entries) {
    if (typeof value === "number") continue;
    if (!Array.isArray(value) || !value.every((entry) => typeof entry === "number"))
      throw new Error("Unsupported Wave 4 auth limit");
  }
  for (const [name, value] of entries) {
    if (typeof value === "number") scalarEntries.push([name, value]);
    else arrayEntries.push([name, value as number[]]);
  }
  const typescript = `// biome-ignore-all format: generated source\n// Generated by typescript/scripts/generate.mts. Do not edit.\nexport const ${names.typescript} = Object.freeze(${typescriptValue(limits)} as const);\n`;
  const swift = `// Generated by typescript/scripts/generate.mts. Do not edit.\nimport Foundation\n\npublic enum ${names.swift} {\n${scalarEntries
    .map(([name, value]) => `  public static let ${name} = ${swiftIntegerLiteral(value)}`)
    .concat(
      arrayEntries.map(
        ([name, values]) =>
          `  public static let ${name}: [UInt64] = [${values.map(swiftIntegerLiteral).join(", ")}]`,
      ),
    )
    .join("\n")}\n}\n`;
  const goScalars = scalarEntries
    .map(([name, value]) => `\t${names.go}${goExportName(pascalCase(name))} uint64 = ${value}`)
    .concat(
      arrayEntries.flatMap(([name, values]) =>
        values.map(
          (value, index) =>
            `\t${names.go}${goExportName(pascalCase(name))}AfterAttempt${index + 1} uint64 = ${value}`,
        ),
      ),
    )
    .join("\n");
  const goArrays = arrayEntries
    .map(
      ([name, values]) =>
        `var ${names.go}${goExportName(pascalCase(name))} = [...]uint64{${values
          .map((_, index) => `${names.go}${goExportName(pascalCase(name))}AfterAttempt${index + 1}`)
          .join(", ")}}`,
    )
    .join("\n\n");
  const go = `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n\npackage ${names.goPackage ?? "wave4auth"}\n\nconst (\n${goScalars}\n)\n${goArrays === "" ? "" : `\n${goArrays}\n`}`;
  return { typescript, swift, go };
}

/** Validates and renders the closed build-time limits for destructive preflight. */
export function renderDestructiveOSFactLimitBindings(
  limits: JsonObject,
): ReturnType<typeof renderWave4AuthLimitBindings> {
  const { formatVersion, osFactMaximumAgeSeconds, osFactRefreshWaitSeconds } = limits;
  if (
    Object.keys(limits).length !== 3 ||
    formatVersion !== 1 ||
    ![osFactMaximumAgeSeconds, osFactRefreshWaitSeconds].every(
      (value) => typeof value === "number" && Number.isSafeInteger(value) && value > 0,
    )
  ) {
    throw new Error("unsupported destructive OS-fact limits");
  }
  return renderWave4AuthLimitBindings(
    { formatVersion, osFactMaximumAgeSeconds, osFactRefreshWaitSeconds },
    {
      typescript: "destructiveOSFactLimitsV1",
      swift: "DestructiveOSFactLimitsV1",
      go: "DestructiveOSFactLimitsV1",
      goPackage: "protocol",
    },
  );
}

const runtimeSurfaceStatusExpectedLimits = {
  formatVersion: 1,
  protocolVersion: 1,
  maximumDocumentBytes: 512,
  maximumUnixMilliseconds: 253_402_300_799_000,
  maximumFutureSkewMilliseconds: 300_000,
} as const;

function runtimeSurfaceStatusLimits(
  limits: JsonObject,
): Record<keyof typeof runtimeSurfaceStatusExpectedLimits, number> {
  const expectedLimits = [
    "formatVersion",
    "protocolVersion",
    "maximumDocumentBytes",
    "maximumUnixMilliseconds",
    "maximumFutureSkewMilliseconds",
  ] as const;
  if (
    Object.keys(limits).length !== expectedLimits.length ||
    expectedLimits.some(
      (name) =>
        typeof limits[name] !== "number" ||
        !Number.isSafeInteger(limits[name]) ||
        (limits[name] as number) < 0 ||
        limits[name] !== runtimeSurfaceStatusExpectedLimits[name],
    )
  ) {
    throw new Error("unsupported runtime-surface status limits");
  }
  return Object.fromEntries(expectedLimits.map((name) => [name, limits[name]])) as Record<
    (typeof expectedLimits)[number],
    number
  >;
}

/** Renders the schema from the immutable language-neutral v1 limits. */
export function renderRuntimeSurfaceStatusSchema(limits: JsonObject): string {
  const numericLimits = runtimeSurfaceStatusLimits(limits);
  return `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:brewmdm:protocol:runtime-surface-status:v1",
  "type": "object",
  "additionalProperties": false,
  "required": ["schemaId", "protocolVersion", "state", "reportedAtUnixMilliseconds"],
  "properties": {
    "schemaId": {
      "const": "urn:brewmdm:protocol:runtime-surface-status:v1"
    },
    "protocolVersion": {
      "const": ${numericLimits.protocolVersion}
    },
    "state": {
      "enum": ["startup-retrying", "surfaces-ready"]
    },
    "reportedAtUnixMilliseconds": {
      "type": "integer",
      "minimum": 0,
      "maximum": ${numericLimits.maximumUnixMilliseconds}
    }
  }
}\n`;
}

/** Renders the closed runtime-surface status model and its language-neutral limits. */
export function renderRuntimeSurfaceStatusBindings(
  limits: JsonObject,
  schema: JsonObject,
): {
  readonly schema: string;
  readonly typescript: string;
  readonly swift: string;
  readonly go: string;
} {
  const numericLimits = runtimeSurfaceStatusLimits(limits);
  const renderedSchema = renderRuntimeSurfaceStatusSchema(limits);
  if (!isDeepStrictEqual(schema, JSON.parse(renderedSchema))) {
    throw new Error("unsupported runtime-surface status schema");
  }
  const schemaId = schema.$id;
  const required = strings(schema.required, "runtime-surface status required members");
  const properties = object(schema.properties, "runtime-surface status properties");
  const expectedMembers = [
    "schemaId",
    "protocolVersion",
    "state",
    "reportedAtUnixMilliseconds",
  ] as const;
  if (
    schema.type !== "object" ||
    schema.additionalProperties !== false ||
    schemaId !== "urn:brewmdm:protocol:runtime-surface-status:v1" ||
    required.length !== expectedMembers.length ||
    expectedMembers.some((name) => !required.includes(name)) ||
    Object.keys(properties).length !== expectedMembers.length ||
    expectedMembers.some((name) => !Object.hasOwn(properties, name))
  ) {
    throw new Error("unsupported runtime-surface status schema");
  }
  const schemaIDProperty = object(properties.schemaId, "runtime-surface status schemaId");
  const protocolVersionProperty = object(
    properties.protocolVersion,
    "runtime-surface status protocolVersion",
  );
  const stateProperty = object(properties.state, "runtime-surface status state");
  const timestampProperty = object(
    properties.reportedAtUnixMilliseconds,
    "runtime-surface status timestamp",
  );
  const states = strings(stateProperty.enum, "runtime-surface status states");
  if (
    schemaIDProperty.const !== schemaId ||
    protocolVersionProperty.const !== limits.protocolVersion ||
    protocolVersionProperty.const !== 1 ||
    states.length !== 2 ||
    states[0] !== "startup-retrying" ||
    states[1] !== "surfaces-ready" ||
    timestampProperty.type !== "integer" ||
    timestampProperty.minimum !== 0 ||
    timestampProperty.maximum !== limits.maximumUnixMilliseconds
  ) {
    throw new Error("unsupported runtime-surface status schema values");
  }
  const fingerprint = createHash("sha256").update(JSON.stringify({ limits, schema })).digest("hex");
  const typescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate.mts. Do not edit.
// schema-fingerprint: ${fingerprint}
export const runtimeSurfaceStatusSchemaIdV1 = ${JSON.stringify(schemaId)} as const;
export const runtimeSurfaceStatusProtocolVersionV1 = ${numericLimits.protocolVersion} as const;
export const runtimeSurfaceStatusLimitsV1 = Object.freeze(${typescriptValue(numericLimits)} as const);
export type RuntimeSurfaceStatusStateV1 = "startup-retrying" | "surfaces-ready";
export interface RuntimeSurfaceStatusV1 {
  readonly schemaId: typeof runtimeSurfaceStatusSchemaIdV1;
  readonly protocolVersion: typeof runtimeSurfaceStatusProtocolVersionV1;
  readonly state: RuntimeSurfaceStatusStateV1;
  readonly reportedAtUnixMilliseconds: number;
}
`;
  const swift = `// Generated by typescript/scripts/generate.mts. Do not edit.
// schema-fingerprint: ${fingerprint}
import Foundation

public enum RuntimeSurfaceStatusStateV1: String, Codable, Equatable, Sendable {
  case startupRetrying = "startup-retrying"
  case surfacesReady = "surfaces-ready"
}

public struct RuntimeSurfaceStatusV1: Codable, Equatable, Sendable {
  public let schemaId: String
  public let protocolVersion: UInt64
  public let state: RuntimeSurfaceStatusStateV1
  public let reportedAtUnixMilliseconds: UInt64
  public init(state: RuntimeSurfaceStatusStateV1, reportedAtUnixMilliseconds: UInt64) {
    schemaId = ${JSON.stringify(schemaId)}
    protocolVersion = ${numericLimits.protocolVersion}
    self.state = state
    self.reportedAtUnixMilliseconds = reportedAtUnixMilliseconds
  }
}

public enum RuntimeSurfaceStatusProtocolV1 {
  public static let schemaId = ${JSON.stringify(schemaId)}
  public static let protocolVersion: UInt64 = ${numericLimits.protocolVersion}
  public static let maximumDocumentBytes = ${swiftIntegerLiteral(numericLimits.maximumDocumentBytes)}
  public static let maximumUnixMilliseconds: UInt64 = ${swiftIntegerLiteral(numericLimits.maximumUnixMilliseconds)}
  public static let maximumFutureSkewMilliseconds: UInt64 = ${swiftIntegerLiteral(numericLimits.maximumFutureSkewMilliseconds)}
}
`;
  const go = `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.
// schema-fingerprint: ${fingerprint}

package runtimesurfacestatus

const (
	RuntimeSurfaceStatusV1FormatVersion uint64 = ${numericLimits.formatVersion}
	RuntimeSurfaceStatusV1ProtocolVersion uint64 = ${numericLimits.protocolVersion}
	RuntimeSurfaceStatusSchemaIDV1 = ${JSON.stringify(schemaId)}
	RuntimeSurfaceStatusMaximumDocumentBytesV1 uint64 = ${numericLimits.maximumDocumentBytes}
	RuntimeSurfaceStatusMaximumUnixMillisecondsV1 uint64 = ${numericLimits.maximumUnixMilliseconds}
	RuntimeSurfaceStatusMaximumFutureSkewMillisecondsV1 uint64 = ${numericLimits.maximumFutureSkewMilliseconds}
)

type StateV1 string

const (
	StateV1StartupRetrying StateV1 = "startup-retrying"
	StateV1SurfacesReady StateV1 = "surfaces-ready"
)

type StatusV1 struct {
	SchemaID string ${String.fromCharCode(96)}json:"schemaId"${String.fromCharCode(96)}
	ProtocolVersion uint64 ${String.fromCharCode(96)}json:"protocolVersion"${String.fromCharCode(96)}
	State StateV1 ${String.fromCharCode(96)}json:"state"${String.fromCharCode(96)}
	ReportedAtUnixMilliseconds uint64 ${String.fromCharCode(96)}json:"reportedAtUnixMilliseconds"${String.fromCharCode(96)}
}
`;
  return { schema: renderedSchema, typescript, swift, go };
}

/** Renders the closed catalogue records and their language-neutral limits. */
export function renderCatalogueBindings(
  limits: JsonObject,
  entrySchema: JsonObject,
  requestSchema: JsonObject,
  commandLimits: JsonObject,
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  const catalogueLimits = renderWave4AuthLimitBindings(limits, {
    typescript: "catalogueLimitsV1",
    swift: "CatalogueLimitsV1",
    go: "CatalogueV1",
    goPackage: "catalogue",
  });
  const entryID = entrySchema.$id;
  const requestID = requestSchema.$id;
  const maximumSafeInteger = commandLimits.maximumSafeInteger;
  const packageIdentityUtf8Bytes = commandLimits.packageIdentityUtf8Bytes;
  if (
    typeof entryID !== "string" ||
    typeof requestID !== "string" ||
    typeof maximumSafeInteger !== "number" ||
    typeof packageIdentityUtf8Bytes !== "number"
  ) {
    throw new Error("unsupported catalogue protocol source");
  }
  const fingerprint = createHash("sha256")
    .update(JSON.stringify({ limits, entrySchema, requestSchema, commandLimits }))
    .digest("hex");
  const catalogueGoLimits = catalogueLimits.go.replace(
    "// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n\npackage catalogue\n\n",
    "",
  );
  const typescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate.mts. Do not edit.
// schema-fingerprint: ${fingerprint}

${catalogueLimits.typescript}

export const catalogueEntrySchemaIdV1 = ${JSON.stringify(entryID)} as const;
export const catalogueRequestSchemaIdV1 = ${JSON.stringify(requestID)} as const;
export type CataloguePackageKindV1 = "formula" | "cask";
export type CatalogueRequestStateV1 = "pending" | "approved" | "rejected" | "withdrawn";
export interface CatalogueLocalMacOSUserV1 { readonly kind: "local-macos-user"; readonly uid: number; readonly auditSessionId: number; }
export type CatalogueRequestCreatorV1 =
  | { readonly kind: "console-user"; readonly userId: string }
  | { readonly kind: "device-self-service"; readonly deviceId: string; readonly localUser: CatalogueLocalMacOSUserV1 };
export interface CatalogueEntryV1 {
  readonly schemaId: typeof catalogueEntrySchemaIdV1; readonly protocolVersion: 1;
  readonly identity: string; readonly kind: CataloguePackageKindV1; readonly displayName: string;
  readonly description: string | null; readonly homepage: string | null; readonly availableVersion: string | null;
  readonly required: boolean; readonly selfInstallable: boolean; readonly selfInstallUnavailableReason: string | null;
}
export interface CatalogueRequestV1 {
  readonly schemaId: typeof catalogueRequestSchemaIdV1; readonly protocolVersion: 1; readonly requestId: string;
  readonly kind: CataloguePackageKindV1; readonly identity: string; readonly creator: CatalogueRequestCreatorV1;
  readonly justification: string; readonly state: CatalogueRequestStateV1; readonly createdAt: number; readonly stateChangedAt: number;
  readonly stateChangedByUserId: string | null; readonly rejectionReason: string | null; readonly proposedPolicyRevisionId: string | null;
}
const catalogueIdentityV1 = /^[a-z0-9][a-z0-9-]{0,38}\\/[a-z0-9][a-z0-9-]{0,98}\\/[a-z0-9][a-z0-9+@._-]{0,127}$/;
const catalogueUUIDV1 = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const catalogueTextV1 = (value: unknown, maximum: number, empty = false): value is string => typeof value === "string" && (empty || value.length > 0) && new TextEncoder().encode(value).byteLength <= maximum;
const catalogueOptionalTextV1 = (value: unknown, maximum: number): value is string | null => value === null || catalogueTextV1(value, maximum);
const catalogueUnixSecondsV1 = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= ${maximumSafeInteger};
const catalogueRecordV1 = (value: unknown, keys: readonly string[]): Record<string, unknown> | null => {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>; return Object.keys(record).length === keys.length && keys.every((key) => key in record) ? record : null;
};
export function validateCatalogueEntryV1(value: unknown): value is CatalogueEntryV1 {
  const entry = catalogueRecordV1(value, ["schemaId","protocolVersion","identity","kind","displayName","description","homepage","availableVersion","required","selfInstallable","selfInstallUnavailableReason"]);
  if (!entry || entry.schemaId !== catalogueEntrySchemaIdV1 || entry.protocolVersion !== 1 || !catalogueTextV1(entry.identity, ${packageIdentityUtf8Bytes}) || !catalogueIdentityV1.test(entry.identity) || (entry.kind !== "formula" && entry.kind !== "cask") || !catalogueTextV1(entry.displayName, catalogueLimitsV1.displayNameUtf8BytesMaximum) || !catalogueOptionalTextV1(entry.description, catalogueLimitsV1.descriptionUtf8BytesMaximum) || !catalogueOptionalTextV1(entry.homepage, catalogueLimitsV1.homepageUtf8BytesMaximum) || !catalogueOptionalTextV1(entry.availableVersion, catalogueLimitsV1.availableVersionUtf8BytesMaximum) || typeof entry.required !== "boolean" || typeof entry.selfInstallable !== "boolean" || !catalogueOptionalTextV1(entry.selfInstallUnavailableReason, catalogueLimitsV1.selfInstallUnavailableReasonUtf8BytesMaximum)) return false;
  return entry.selfInstallable ? entry.kind === "formula" && entry.selfInstallUnavailableReason === null : typeof entry.selfInstallUnavailableReason === "string" && entry.selfInstallUnavailableReason.length > 0;
}
export function validateCatalogueRequestV1(value: unknown): value is CatalogueRequestV1 {
  const request = catalogueRecordV1(value, ["schemaId","protocolVersion","requestId","kind","identity","creator","justification","state","createdAt","stateChangedAt","stateChangedByUserId","rejectionReason","proposedPolicyRevisionId"]);
  if (!request || request.schemaId !== catalogueRequestSchemaIdV1 || request.protocolVersion !== 1 || typeof request.requestId !== "string" || !catalogueUUIDV1.test(request.requestId) || (request.kind !== "formula" && request.kind !== "cask") || !catalogueTextV1(request.identity, ${packageIdentityUtf8Bytes}) || !catalogueIdentityV1.test(request.identity) || !catalogueTextV1(request.justification, catalogueLimitsV1.justificationUtf8BytesMaximum) || !catalogueUnixSecondsV1(request.createdAt) || !catalogueUnixSecondsV1(request.stateChangedAt) || request.stateChangedAt < request.createdAt || !catalogueOptionalTextV1(request.rejectionReason, catalogueLimitsV1.rejectionReasonUtf8BytesMaximum)) return false;
  const creator = catalogueRecordV1(request.creator, ["kind","userId"]) ?? catalogueRecordV1(request.creator, ["kind","deviceId","localUser"]);
  const validCreator = creator?.kind === "console-user" ? typeof creator.userId === "string" && catalogueUUIDV1.test(creator.userId) : creator?.kind === "device-self-service" && typeof creator.deviceId === "string" && catalogueUUIDV1.test(creator.deviceId) && (() => { const localUser = catalogueRecordV1(creator.localUser, ["kind","uid","auditSessionId"]); return localUser?.kind === "local-macos-user" && typeof localUser.uid === "number" && Number.isSafeInteger(localUser.uid) && localUser.uid >= catalogueLimitsV1.localUserUIDMinimum && localUser.uid <= catalogueLimitsV1.localUserUIDMaximum && typeof localUser.auditSessionId === "number" && Number.isSafeInteger(localUser.auditSessionId) && localUser.auditSessionId >= catalogueLimitsV1.localUserAuditSessionIDMinimum && localUser.auditSessionId <= catalogueLimitsV1.localUserAuditSessionIDMaximum; })();
  if (!validCreator || (request.state !== "pending" && request.state !== "approved" && request.state !== "rejected" && request.state !== "withdrawn") || !(request.stateChangedByUserId === null || typeof request.stateChangedByUserId === "string" && catalogueUUIDV1.test(request.stateChangedByUserId)) || !(request.proposedPolicyRevisionId === null || typeof request.proposedPolicyRevisionId === "string" && catalogueUUIDV1.test(request.proposedPolicyRevisionId))) return false;
  if (request.state === "approved") return request.stateChangedByUserId !== null && request.rejectionReason === null && request.proposedPolicyRevisionId !== null;
  if (request.state === "rejected") return request.stateChangedByUserId !== null && typeof request.rejectionReason === "string" && request.rejectionReason.length > 0 && request.proposedPolicyRevisionId === null;
  return request.stateChangedByUserId === null && request.rejectionReason === null && request.proposedPolicyRevisionId === null;
}
`;
  const swift = `// Generated by typescript/scripts/generate.mts. Do not edit.
// schema-fingerprint: ${fingerprint}
import Foundation

${catalogueLimits.swift}

public enum CataloguePackageKindV1: String, Codable, Sendable { case formula; case cask }
public enum CatalogueRequestStateV1: String, Codable, Sendable { case pending; case approved; case rejected; case withdrawn }
public struct CatalogueLocalMacOSUserV1: Codable, Equatable, Sendable { public let kind: String; public let uid: UInt64; public let auditSessionId: Int64; public init(uid: UInt64, auditSessionId: Int64) { kind = "local-macos-user"; self.uid = uid; self.auditSessionId = auditSessionId } }
public enum CatalogueRequestCreatorV1: Equatable, Sendable { case consoleUser(userId: String); case deviceSelfService(deviceId: String, localUser: CatalogueLocalMacOSUserV1) }
public struct CatalogueEntryV1: Equatable, Sendable { public let identity: String; public let kind: CataloguePackageKindV1; public let displayName: String; public let description: String?; public let homepage: String?; public let availableVersion: String?; public let required: Bool; public let selfInstallable: Bool; public let selfInstallUnavailableReason: String?; public init(identity: String, kind: CataloguePackageKindV1, displayName: String, description: String?, homepage: String?, availableVersion: String?, required: Bool, selfInstallable: Bool, selfInstallUnavailableReason: String?) { self.identity = identity; self.kind = kind; self.displayName = displayName; self.description = description; self.homepage = homepage; self.availableVersion = availableVersion; self.required = required; self.selfInstallable = selfInstallable; self.selfInstallUnavailableReason = selfInstallUnavailableReason } }
public struct CatalogueRequestV1: Equatable, Sendable { public let requestId: String; public let kind: CataloguePackageKindV1; public let identity: String; public let creator: CatalogueRequestCreatorV1; public let justification: String; public let state: CatalogueRequestStateV1; public let createdAt: UInt64; public let stateChangedAt: UInt64; public let stateChangedByUserId: String?; public let rejectionReason: String?; public let proposedPolicyRevisionId: String?; public init(requestId: String, kind: CataloguePackageKindV1, identity: String, creator: CatalogueRequestCreatorV1, justification: String, state: CatalogueRequestStateV1, createdAt: UInt64, stateChangedAt: UInt64, stateChangedByUserId: String?, rejectionReason: String?, proposedPolicyRevisionId: String?) { self.requestId = requestId; self.kind = kind; self.identity = identity; self.creator = creator; self.justification = justification; self.state = state; self.createdAt = createdAt; self.stateChangedAt = stateChangedAt; self.stateChangedByUserId = stateChangedByUserId; self.rejectionReason = rejectionReason; self.proposedPolicyRevisionId = proposedPolicyRevisionId } }
public enum CatalogueProtocolV1 { public static let entrySchemaID = ${JSON.stringify(entryID)}; public static let requestSchemaID = ${JSON.stringify(requestID)}; private static let identityPattern = "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$"; private static func text(_ value: String, _ maximum: Int, empty: Bool = false) -> Bool { (empty || !value.isEmpty) && value.utf8.count <= maximum }; private static func identity(_ value: String) -> Bool { value.utf8.count <= ${packageIdentityUtf8Bytes} && fullyMatches(value, identityPattern) }; private static func uuid(_ value: String) -> Bool { UUID(uuidString: value)?.uuidString.lowercased() == value }; public static func valid(_ value: CatalogueEntryV1) -> Bool { identity(value.identity) && text(value.displayName, Int(CatalogueLimitsV1.displayNameUtf8BytesMaximum)) && value.description.map { text($0, Int(CatalogueLimitsV1.descriptionUtf8BytesMaximum)) } ?? true && value.homepage.map { text($0, Int(CatalogueLimitsV1.homepageUtf8BytesMaximum)) } ?? true && value.availableVersion.map { text($0, Int(CatalogueLimitsV1.availableVersionUtf8BytesMaximum)) } ?? true && (value.selfInstallable ? value.kind == .formula && value.selfInstallUnavailableReason == nil : value.selfInstallUnavailableReason.map { text($0, Int(CatalogueLimitsV1.selfInstallUnavailableReasonUtf8BytesMaximum)) } ?? false) }; public static func valid(_ value: CatalogueRequestV1) -> Bool { guard uuid(value.requestId), identity(value.identity), text(value.justification, Int(CatalogueLimitsV1.justificationUtf8BytesMaximum)), value.createdAt <= ${maximumSafeInteger}, value.stateChangedAt >= value.createdAt && value.stateChangedAt <= ${maximumSafeInteger} else { return false }; let creatorValid: Bool; switch value.creator { case let .consoleUser(userID): creatorValid = uuid(userID); case let .deviceSelfService(deviceID, localUser): creatorValid = uuid(deviceID) && localUser.kind == "local-macos-user" && localUser.uid >= CatalogueLimitsV1.localUserUIDMinimum && localUser.uid <= CatalogueLimitsV1.localUserUIDMaximum && localUser.auditSessionId >= Int64(CatalogueLimitsV1.localUserAuditSessionIDMinimum) && localUser.auditSessionId <= Int64(CatalogueLimitsV1.localUserAuditSessionIDMaximum) }; guard creatorValid else { return false }; switch value.state { case .pending, .withdrawn: return value.stateChangedByUserId == nil && value.rejectionReason == nil && value.proposedPolicyRevisionId == nil; case .approved: return value.stateChangedByUserId.map(uuid) ?? false && value.rejectionReason == nil && value.proposedPolicyRevisionId.map(uuid) ?? false; case .rejected: return value.stateChangedByUserId.map(uuid) ?? false && value.rejectionReason.map { text($0, Int(CatalogueLimitsV1.rejectionReasonUtf8BytesMaximum)) } ?? false && value.proposedPolicyRevisionId == nil } } }
`;
  const go = `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.
// schema-fingerprint: ${fingerprint}

package catalogue

import (
  "regexp"
  "unicode/utf8"
)

${catalogueGoLimits}

const (
  CatalogueEntryV1SchemaID = ${JSON.stringify(entryID)}
  CatalogueRequestV1SchemaID = ${JSON.stringify(requestID)}
  catalogueMaximumSafeInteger uint64 = ${maximumSafeInteger}
)
type CataloguePackageKindV1 string
const ( CataloguePackageKindV1Formula CataloguePackageKindV1 = "formula"; CataloguePackageKindV1Cask CataloguePackageKindV1 = "cask" )
type CatalogueRequestStateV1 string
const ( CatalogueRequestStateV1Pending CatalogueRequestStateV1 = "pending"; CatalogueRequestStateV1Approved CatalogueRequestStateV1 = "approved"; CatalogueRequestStateV1Rejected CatalogueRequestStateV1 = "rejected"; CatalogueRequestStateV1Withdrawn CatalogueRequestStateV1 = "withdrawn" )
type CatalogueLocalMacOSUserV1 struct { Kind string \`json:"kind"\`; UID uint64 \`json:"uid"\`; AuditSessionID int64 \`json:"auditSessionId"\` }
type CatalogueRequestCreatorV1 struct { Kind string \`json:"kind"\`; UserID *string \`json:"userId,omitempty"\`; DeviceID *string \`json:"deviceId,omitempty"\`; LocalUser *CatalogueLocalMacOSUserV1 \`json:"localUser,omitempty"\` }
type CatalogueEntryV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint8 \`json:"protocolVersion"\`; Identity string \`json:"identity"\`; Kind CataloguePackageKindV1 \`json:"kind"\`; DisplayName string \`json:"displayName"\`; Description *string \`json:"description"\`; Homepage *string \`json:"homepage"\`; AvailableVersion *string \`json:"availableVersion"\`; Required bool \`json:"required"\`; SelfInstallable bool \`json:"selfInstallable"\`; SelfInstallUnavailableReason *string \`json:"selfInstallUnavailableReason"\` }
type CatalogueRequestV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint8 \`json:"protocolVersion"\`; RequestID string \`json:"requestId"\`; Kind CataloguePackageKindV1 \`json:"kind"\`; Identity string \`json:"identity"\`; Creator CatalogueRequestCreatorV1 \`json:"creator"\`; Justification string \`json:"justification"\`; State CatalogueRequestStateV1 \`json:"state"\`; CreatedAt uint64 \`json:"createdAt"\`; StateChangedAt uint64 \`json:"stateChangedAt"\`; StateChangedByUserID *string \`json:"stateChangedByUserId"\`; RejectionReason *string \`json:"rejectionReason"\`; ProposedPolicyRevisionID *string \`json:"proposedPolicyRevisionId"\` }
var catalogueIdentityV1 = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$")
var catalogueUUIDV1 = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
func catalogueTextV1(value string, maximum uint64, empty bool) bool { return utf8.ValidString(value) && (empty || value != "") && uint64(len(value)) <= maximum }
func catalogueIdentityValidV1(value string) bool { return catalogueTextV1(value, ${packageIdentityUtf8Bytes}, false) && catalogueIdentityV1.MatchString(value) }
func ValidCatalogueEntryV1(value CatalogueEntryV1) bool { if value.SchemaID != CatalogueEntryV1SchemaID || value.ProtocolVersion != 1 || !catalogueIdentityValidV1(value.Identity) || (value.Kind != CataloguePackageKindV1Formula && value.Kind != CataloguePackageKindV1Cask) || !catalogueTextV1(value.DisplayName, CatalogueV1DisplayNameUTF8BytesMaximum, false) { return false }; for _, field := range []struct { value *string; maximum uint64 }{{value.Description, CatalogueV1DescriptionUTF8BytesMaximum}, {value.Homepage, CatalogueV1HomepageUTF8BytesMaximum}, {value.AvailableVersion, CatalogueV1AvailableVersionUTF8BytesMaximum}} { if field.value != nil && !catalogueTextV1(*field.value, field.maximum, false) { return false } }; if value.SelfInstallable { return value.Kind == CataloguePackageKindV1Formula && value.SelfInstallUnavailableReason == nil }; return value.SelfInstallUnavailableReason != nil && catalogueTextV1(*value.SelfInstallUnavailableReason, CatalogueV1SelfInstallUnavailableReasonUTF8BytesMaximum, false) }
func ValidCatalogueRequestV1(value CatalogueRequestV1) bool { if value.SchemaID != CatalogueRequestV1SchemaID || value.ProtocolVersion != 1 || !catalogueUUIDV1.MatchString(value.RequestID) || (value.Kind != CataloguePackageKindV1Formula && value.Kind != CataloguePackageKindV1Cask) || !catalogueIdentityValidV1(value.Identity) || !catalogueTextV1(value.Justification, CatalogueV1JustificationUTF8BytesMaximum, false) || value.CreatedAt > catalogueMaximumSafeInteger || value.StateChangedAt < value.CreatedAt || value.StateChangedAt > catalogueMaximumSafeInteger { return false }; creator := value.Creator; if creator.Kind == "console-user" { if creator.UserID == nil || creator.DeviceID != nil || creator.LocalUser != nil || !catalogueUUIDV1.MatchString(*creator.UserID) { return false } } else if creator.Kind == "device-self-service" { if creator.UserID != nil || creator.DeviceID == nil || creator.LocalUser == nil || !catalogueUUIDV1.MatchString(*creator.DeviceID) || creator.LocalUser.Kind != "local-macos-user" || creator.LocalUser.UID < CatalogueV1LocalUserUIDMinimum || creator.LocalUser.UID > CatalogueV1LocalUserUIDMaximum || creator.LocalUser.AuditSessionID < int64(CatalogueV1LocalUserAuditSessionIDMinimum) || creator.LocalUser.AuditSessionID > int64(CatalogueV1LocalUserAuditSessionIDMaximum) { return false } } else { return false }; validUUID := func(value *string) bool { return value != nil && catalogueUUIDV1.MatchString(*value) }; switch value.State { case CatalogueRequestStateV1Pending, CatalogueRequestStateV1Withdrawn: return value.StateChangedByUserID == nil && value.RejectionReason == nil && value.ProposedPolicyRevisionID == nil; case CatalogueRequestStateV1Approved: return validUUID(value.StateChangedByUserID) && value.RejectionReason == nil && validUUID(value.ProposedPolicyRevisionID); case CatalogueRequestStateV1Rejected: return validUUID(value.StateChangedByUserID) && value.RejectionReason != nil && catalogueTextV1(*value.RejectionReason, CatalogueV1RejectionReasonUTF8BytesMaximum, false) && value.ProposedPolicyRevisionID == nil; default: return false } }
`;
  return { typescript, swift, go };
}

/** Renders v2 device-authentication limits and the wire model used by Go. */
export function renderDeviceAuthenticationV2Bindings(
  limits: JsonObject,
  authenticationSchema: JsonObject,
  enrollmentSchema: JsonObject,
): {
  readonly typescript: string;
  readonly swift: string;
  readonly go: string;
} {
  const entries = Object.entries(limits);
  for (const [, value] of entries) {
    if (typeof value !== "number") throw new Error("Unsupported device-authentication v2 limit");
  }
  const authenticationDefinitions = object(
    authenticationSchema.$defs,
    "v2 authentication definitions",
  );
  const proofChallenge = object(authenticationDefinitions.proofChallenge, "v2 proof challenge");
  const properties = object(proofChallenge.properties, "v2 proof challenge properties");
  const required = strings(proofChallenge.required, "v2 proof challenge required");
  const enrollmentDefinitions = object(enrollmentSchema.$defs, "v2 enrollment definitions");
  const endpointUpdateVariant = object(
    enrollmentDefinitions.endpointUpdateVariant,
    "v2 endpoint update variant",
  );
  const endpointUpdateVariants = strings(
    endpointUpdateVariant.enum,
    "v2 endpoint update variant values",
  );
  if (
    endpointUpdateVariant.type !== "string" ||
    endpointUpdateVariants.length !== 2 ||
    endpointUpdateVariants[0] !== "test" ||
    endpointUpdateVariants[1] !== "production"
  ) {
    throw new Error("Unsupported v2 endpoint update variant vocabulary");
  }
  if (
    Object.keys(properties).length !== required.length ||
    !required.every((name) => name in properties)
  ) {
    throw new Error("Unsupported v2 proof challenge shape");
  }
  const schemaFingerprint = createHash("sha256")
    .update(JSON.stringify({ authenticationSchema, enrollmentSchema }))
    .digest("hex");
  const goFields = required
    .filter((name) => name !== "messageType")
    .map((name) => {
      const property = object(properties[name], `v2 proof challenge property ${name}`);
      const type =
        name === "protocolVersion"
          ? "uint8"
          : property.$ref === "#/$defs/unixSeconds"
            ? "uint64"
            : "string";
      return `\t${goExportName(pascalCase(name))} ${type} \`json:"${name}"\``;
    })
    .join("\n");
  const typescriptEndpointUpdateVariants = `[${endpointUpdateVariants
    .map((value) => JSON.stringify(value))
    .join(", ")}]`;
  const typescript = `// Generated by typescript/scripts/generate.mts. Do not edit.\n// schema-fingerprint: ${schemaFingerprint}\nexport const endpointUpdateVariantsV1 = Object.freeze(${typescriptEndpointUpdateVariants} as const);\nexport type EndpointUpdateVariantV1 = (typeof endpointUpdateVariantsV1)[number];\n\nexport const deviceAuthenticationLimitsV2 = Object.freeze(${typescriptValue(limits)} as const);\n`;
  const swiftCases = endpointUpdateVariants.map((value) => `  case ${value}`).join("\n");
  const swift = `// Generated by typescript/scripts/generate.mts. Do not edit.\n// schema-fingerprint: ${schemaFingerprint}\nimport Foundation\n\npublic enum EndpointUpdateVariantV1: String, Codable, Sendable {\n${swiftCases}\n}\n\npublic enum DeviceAuthenticationV2Limits {\n${entries
    .map(([name, value]) => `  public static let ${name} = ${swiftIntegerLiteral(value as number)}`)
    .join("\n")}\n}\n`;
  const goVariantConstants = endpointUpdateVariants
    .map(
      (value) =>
        `\tEndpointUpdateVariantV1${goExportName(pascalCase(value))} EndpointUpdateVariantV1 = ${JSON.stringify(value)}`,
    )
    .join("\n");
  const go = `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n// schema-fingerprint: ${schemaFingerprint}\n\npackage deviceauthv2\n\ntype EndpointUpdateVariantV1 string\n\nconst (\n${goVariantConstants}\n)\n\nconst (\n${entries
    .map(
      ([name, value]) =>
        `\tDeviceAuthenticationV2${goExportName(pascalCase(name))} uint64 = ${value}`,
    )
    .join("\n")}\n)\n\ntype SignedEnvelope struct {\n${goFields}\n}\n`;
  return { typescript, swift, go };
}

/** Renders lifecycle limits and its signed proof model for Go. */
export function renderDeviceLifecycleV1Bindings(
  limits: JsonObject,
  lifecycleSchema: JsonObject,
): { readonly go: string } {
  const entries = Object.entries(limits);
  for (const [, value] of entries) {
    if (typeof value !== "number") throw new Error("Unsupported device-lifecycle v1 limit");
  }
  const definitions = object(lifecycleSchema.$defs, "lifecycle definitions");
  const proofChallenge = object(definitions.proofChallenge, "lifecycle proof challenge");
  const properties = object(proofChallenge.properties, "lifecycle proof challenge properties");
  const required = strings(proofChallenge.required, "lifecycle proof challenge required");
  if (
    Object.keys(properties).length !== required.length ||
    !required.every((name) => name in properties)
  ) {
    throw new Error("Unsupported lifecycle proof challenge shape");
  }
  const unixSeconds = object(definitions.unixSeconds, "lifecycle unix seconds");
  if (typeof unixSeconds.maximum !== "number") {
    throw new Error("Lifecycle unix seconds maximum is required");
  }
  const protocolVersion = object(definitions.protocolVersion, "lifecycle protocol version").const;
  if (typeof protocolVersion !== "number") {
    throw new Error("Lifecycle protocol version is required");
  }
  const schemaFingerprint = createHash("sha256")
    .update(JSON.stringify(lifecycleSchema))
    .digest("hex");
  const goFields = required
    .filter((name) => name !== "messageType")
    .map((name) => {
      const property = object(properties[name], `lifecycle proof challenge property ${name}`);
      const type =
        name === "protocolVersion"
          ? "uint8"
          : property.$ref === "#/$defs/safeInteger" || property.$ref === "#/$defs/unixSeconds"
            ? "uint64"
            : "string";
      return `\t${goExportName(pascalCase(name))} ${type} \`json:"${name}"\``;
    })
    .join("\n");
  return {
    go: `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n// schema-fingerprint: ${schemaFingerprint}\n\npackage devicelifecycle\n\nconst (\n${entries
      .map(
        ([name, value]) => `\tDeviceLifecycleV1${goExportName(pascalCase(name))} uint64 = ${value}`,
      )
      .join(
        "\n",
      )}\n\tDeviceLifecycleV1ProtocolVersion uint64 = ${protocolVersion}\n\tDeviceLifecycleV1MaximumUnixSeconds uint64 = ${unixSeconds.maximum}\n)\n\ntype SignedEnvelope struct {\n${goFields}\n}\n`,
  };
}

/** Renders Go wire models and every policy limit/const consumed by the protocol surface. */
export function renderPolicyGoSource(input: PolicyGoSourceInput): { readonly go: string } {
  const schemaBindings = renderPolicySchemaBindings(input, { verifySchemaLimitDrift: false });
  const constants = [
    ...schemaConstants(input.effectivePolicy, "effectivePolicy"),
    ...schemaConstants(input.trustBootstrap, "policyTrustBootstrap"),
    ...schemaConstants(input.trustTransition, "policyTrustTransition"),
  ];
  const models = renderPolicyGoModels([
    {
      schema: input.effectivePolicy,
      root: "EffectivePolicyBundleV2",
      definitionNames: {
        policySection: "EffectivePolicySectionV2",
        payload: "EffectivePolicyPayloadV2",
        signature: "EffectivePolicySignatureV2",
      },
      propertyNames: {
        "#/$defs/policySection/properties/admission": "EffectivePolicyAdmissionV2",
      },
    },
    { schema: input.trustBootstrap, root: "PolicyTrustBootstrapV2" },
    { schema: input.trustTransition, root: "PolicyTrustTransitionV2" },
  ]);
  return {
    go: `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n\npackage protocol\n\nconst (\n${renderPolicyLimitBindings(input.limits).go}\n${schemaBindings.go}\n${constants
      .map(({ name, value }) => goConstantDeclaration(name, value))
      .join("\n")}\n)\n\n${models}`,
  };
}

/** Renders the closed, declarative device identity custody enrollment record. */
export function renderDeviceEnrollmentRecordBindings(schema: JsonObject): {
  readonly typescript: string;
  readonly swift: string;
  readonly go: string;
} {
  const id = schema.$id;
  const required = schema.required;
  const properties = object(schema.properties, "device enrollment record properties");
  const custody = object(properties.deviceIdentityCustody, "device identity custody").const;
  if (
    schema.$schema !== "https://json-schema.org/draft/2020-12/schema" ||
    id !== "urn:brewmdm:protocol:device-enrollment-record:v1" ||
    schema.title !== "BrewMDM device enrollment record v1" ||
    schema.type !== "object" ||
    schema.additionalProperties !== false ||
    !Array.isArray(required) ||
    required.length !== 1 ||
    required[0] !== "deviceIdentityCustody" ||
    Object.keys(properties).length !== 1 ||
    typeof custody !== "string"
  ) {
    throw new Error("unsupported device enrollment record v1 schema");
  }
  const fingerprint = createHash("sha256").update(JSON.stringify(schema)).digest("hex");
  return {
    typescript: `// Generated by typescript/scripts/generate.mts. Do not edit.\n// schema-fingerprint: ${fingerprint}\n\nexport const deviceEnrollmentRecordSchemaIdV1 =\n  ${JSON.stringify(id)} as const;\nexport const deviceIdentityCustodyV1 = ${JSON.stringify(custody)} as const;\n\nexport interface DeviceEnrollmentRecordV1 {\n  readonly deviceIdentityCustody: typeof deviceIdentityCustodyV1;\n}\n`,
    swift: `// Generated by typescript/scripts/generate.mts. Do not edit.\n// schema-fingerprint: ${fingerprint}\n\npublic enum DeviceEnrollmentRecordV1 {\n  public static let schemaID = ${JSON.stringify(id)}\n  public static let deviceIdentityCustody = ${JSON.stringify(custody)}\n}\n`,
    go: `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n// schema-fingerprint: ${fingerprint}\n\npackage enrollmentrecord\n\nconst (\n\tDeviceEnrollmentRecordV1SchemaID = ${JSON.stringify(id)}\n\tDeviceEnrollmentRecordV1DeviceIdentityCustody = ${JSON.stringify(custody)}\n)\n`,
  };
}

function readSource(path: string): { readonly text: string; readonly json: JsonObject } {
  const text = readFileSync(path, "utf8");
  return { text, json: object(JSON.parse(text), path) };
}

function renderPolicyConstants(language: "typescript" | "swift" | "go"): string {
  const limits = readSource(sourcePaths.effectivePolicyLimits).json;
  const effective = readSource(sourcePaths.effectivePolicySchema).json;
  const bootstrap = readSource(sourcePaths.trustBootstrapSchema).json;
  const transition = readSource(sourcePaths.trustTransitionSchema).json;
  const schemaID = (schema: JsonObject): string => {
    if (typeof schema.$id !== "string") throw new Error("missing schema id");
    return schema.$id;
  };
  const protocolVersion = object(
    object(effective.properties, "effective policy properties").protocolVersion,
    "effective policy protocol version",
  ).const;
  if (typeof protocolVersion !== "number")
    throw new Error("missing effective policy protocol version");
  const models = renderPolicyModels([
    {
      schema: effective,
      typescriptRoot: "EffectivePolicyBundleV2",
      swiftRoot: "EffectivePolicyEnvelopeV2",
      definitionNames: {
        uuid: { typescript: "EffectivePolicyUUIDV2", swift: "EffectivePolicyUUIDV2" },
        safeInteger: {
          typescript: "EffectivePolicySafeIntegerV2",
          swift: "EffectivePolicySafeIntegerV2",
        },
        base64url32: {
          typescript: "EffectivePolicyBase64URL32V2",
          swift: "EffectivePolicyBase64URL32V2",
        },
        p1363Signature: {
          typescript: "EffectivePolicyP1363SignatureV2",
          swift: "EffectivePolicyP1363SignatureV2",
        },
        packageIdentity: {
          typescript: "EffectivePolicyPackageIdentityV2",
          swift: "EffectivePolicyPackageIdentityV2",
        },
        policySection: { typescript: "EffectivePolicySectionV2", swift: "EffectivePolicyRulesV2" },
        payload: { typescript: "EffectivePolicyPayloadV2", swift: "EffectivePolicyPayloadV2" },
        signature: {
          typescript: "EffectivePolicySignatureV2",
          swift: "EffectivePolicySignatureV2",
        },
      },
      propertyNames: {
        "#/$defs/policySection/properties/admission": {
          typescript: "EffectivePolicyAdmissionV2",
          swift: "PolicyAdmissionV2",
        },
      },
    },
    {
      schema: bootstrap,
      typescriptRoot: "PolicyTrustBootstrapV2",
      swiftRoot: "PolicyTrustBootstrapV2",
    },
    {
      schema: transition,
      typescriptRoot: "PolicyTrustTransitionV2",
      swiftRoot: "PolicyTrustTransitionV2",
    },
  ]);
  const limitBindings = renderPolicyLimitBindings(limits);
  const schemaBindings = renderPolicySchemaBindings({
    limits,
    effectivePolicy: effective,
    trustBootstrap: bootstrap,
    trustTransition: transition,
  });
  if (language === "typescript")
    return `// biome-ignore-all format: generated source\n// Generated by typescript/scripts/generate.mts. Do not edit.\n${limitBindings.typescript}\nexport const effectivePolicyProtocolVersionV2 = ${protocolVersion} as const;\nexport const effectivePolicyProtocolSchemaIdsV2 = Object.freeze({ effectivePolicy: ${JSON.stringify(schemaID(effective))}, trustBootstrap: ${JSON.stringify(schemaID(bootstrap))}, trustTransition: ${JSON.stringify(schemaID(transition))} } as const);\n\n${schemaBindings.typescript}\n\n${models.typescript}`;
  if (language === "swift")
    return `// Generated by typescript/scripts/generate.mts. Do not edit.\nimport Foundation\n\n${limitBindings.swift}\n\npublic extension EffectivePolicyProtocolV2 {\n  static let protocolVersion: UInt8 = ${protocolVersion}\n}\n\n${schemaBindings.swift}\n\n${models.swift}`;
  return renderPolicyGoSource({
    limits,
    effectivePolicy: effective,
    trustBootstrap: bootstrap,
    trustTransition: transition,
  }).go;
}

export function renderGeneratedSource(): string {
  const content = readSource(sourcePaths.content);
  const metadata = readSource(sourcePaths.metadata);
  const snapshot = readSource(sourcePaths.snapshot);
  const contentV2 = readSource(sourcePaths.contentV2);
  const snapshotV2 = readSource(sourcePaths.snapshotV2);
  const limits = readSource(sourcePaths.limits);
  const golden = readSource(sourcePaths.golden);
  const invalid = readSource(sourcePaths.invalid);
  const duplicateText = readFileSync(sourcePaths.duplicate, "utf8");
  const surrogateBytes = readFileSync(sourcePaths.surrogate);
  const sourceDigest = createHash("sha256")
    .update(content.text)
    .update(metadata.text)
    .update(snapshot.text)
    .update(contentV2.text)
    .update(snapshotV2.text)
    .update(limits.text)
    .update(golden.text)
    .update(invalid.text)
    .update(duplicateText)
    .update(surrogateBytes)
    .digest("hex");

  const contentDefinitions = object(content.json.$defs, "content $defs");
  const metadataDefinitions = object(metadata.json.$defs, "metadata $defs");
  const snapshotDefinitions = object(snapshot.json.$defs, "snapshot $defs");
  const contentV2Definitions = object(contentV2.json.$defs, "content v2 $defs");
  const snapshotV2Definitions = object(snapshotV2.json.$defs ?? {}, "snapshot v2 $defs");
  const contentReferences = {
    formulaIdentity: "HomebrewInventoryFormulaIdentityV1",
    caskIdentity: "HomebrewInventoryCaskIdentityV1",
    installedVersion: "HomebrewInventoryInstalledVersionV1",
    formula: "HomebrewInventoryFormulaV1",
    cask: "HomebrewInventoryCaskV1",
  };
  const sourceVersionReference = { sourceVersions: "HomebrewInventorySourceVersionsV1" };
  const contentV2References = {
    identity: "HomebrewInventoryIdentityV1",
    outdatedRecord: "HomebrewInventoryOutdatedRecordV2",
    outdatedProjection: "HomebrewInventoryOutdatedProjectionV2",
    catalogueMetadataEntry: "HomebrewInventoryCatalogueMetadataEntryV2",
  };

  const declarations = [
    ["HomebrewInventoryFormulaIdentityV1", contentDefinitions.formulaIdentity],
    ["HomebrewInventoryCaskIdentityV1", contentDefinitions.caskIdentity],
    ["HomebrewInventoryInstalledVersionV1", contentDefinitions.installedVersion],
    ["HomebrewInventoryFormulaV1", contentDefinitions.formula],
    ["HomebrewInventoryCaskV1", contentDefinitions.cask],
    ["HomebrewInventoryContentV1", content.json],
  ] as const;
  const renderedContent = declarations
    .map(
      ([name, schema]) =>
        `export type ${name} = ${schemaType(schema, contentDefinitions, contentReferences)};`,
    )
    .join("\n\n");
  const renderedSourceVersions = `export type HomebrewInventorySourceVersionsV1 = ${schemaType(
    metadataDefinitions.sourceVersions,
    metadataDefinitions,
    sourceVersionReference,
  )};`;
  const renderedMetadata = `export type HomebrewInventoryMetadataV1 = ${schemaType(
    metadata.json,
    metadataDefinitions,
    sourceVersionReference,
  )};`;
  const renderedSnapshot = `export type HomebrewInventorySnapshotV1 = ${schemaType(
    snapshot.json,
    snapshotDefinitions,
    sourceVersionReference,
  )};`;
  const renderedContentV2 = [
    "export type HomebrewInventoryIdentityV1 = HomebrewInventoryFormulaIdentityV1 | HomebrewInventoryCaskIdentityV1;",
    `export type HomebrewInventoryOutdatedRecordV2 = ${schemaType(
      contentV2Definitions.outdatedRecord,
      contentV2Definitions,
      contentV2References,
    )};`,
    `export type HomebrewInventoryOutdatedProjectionV2 = ${schemaType(
      contentV2Definitions.outdatedProjection,
      contentV2Definitions,
      contentV2References,
    )};`,
    `export type HomebrewInventoryCatalogueMetadataEntryV2 = ${schemaType(
      contentV2Definitions.catalogueMetadataEntry,
      contentV2Definitions,
      contentV2References,
    )};`,
    `export type HomebrewInventoryContentV2 = ${schemaType(
      contentV2.json,
      contentV2Definitions,
      contentV2References,
    )};`,
    `export type HomebrewInventorySnapshotV2 = ${schemaType(
      snapshotV2.json,
      snapshotV2Definitions,
      sourceVersionReference,
    )};`,
  ].join("\n\n");
  const hashRevision = object(
    object(content.json.properties, "content properties").hashRevision,
    "hashRevision",
  ).const;
  const sourceFormat = object(
    object(content.json.properties, "content properties").sourceFormat,
    "sourceFormat",
  ).const;
  const hashRevisionV2 = object(
    object(contentV2.json.properties, "content v2 properties").hashRevision,
    "hashRevision v2",
  ).const;
  const outdatedSourceFormatV2 = object(
    object(contentV2Definitions.outdatedProjection, "outdated projection").properties,
    "outdated projection properties",
  ).sourceFormat;
  const outdatedSourceFormatV2Value = object(
    outdatedSourceFormatV2,
    "outdated source format",
  ).const;

  const errorCodes = strings(invalid.json.errorCodes, "invalid vector errorCodes");
  return `// Generated by typescript/scripts/generate.mts. Do not edit.\n// Source SHA-256: ${sourceDigest}\n\nexport const homebrewInventoryProtocolSourceSha256 =\n  ${JSON.stringify(sourceDigest)} as const;\n\nexport const homebrewInventoryProtocolSchemaIds = Object.freeze({\n  content: ${JSON.stringify(content.json.$id)},\n  metadata: ${JSON.stringify(metadata.json.$id)},\n  snapshot: ${JSON.stringify(snapshot.json.$id)},\n} as const);\n\nexport const homebrewInventoryProtocolSchemaIdsV2 = Object.freeze({\n  content: ${JSON.stringify(contentV2.json.$id)},\n  snapshot: ${JSON.stringify(snapshotV2.json.$id)},\n} as const);\n\nexport const homebrewInventoryHashRevision = ${JSON.stringify(hashRevision)} as const;\nexport const homebrewInventorySourceFormat = ${JSON.stringify(sourceFormat)} as const;\nexport const homebrewInventoryHashRevisionV2 = ${JSON.stringify(hashRevisionV2)} as const;\nexport const homebrewInventoryOutdatedSourceFormatV2 = ${JSON.stringify(outdatedSourceFormatV2Value)} as const;\nexport const homebrewInventoryProtocolErrorCodes = Object.freeze(\n${typescriptValue(errorCodes)} as const,\n);\nexport type HomebrewInventoryProtocolErrorCode =\n  (typeof homebrewInventoryProtocolErrorCodes)[number];\n\nexport const homebrewInventoryProtocolLimits = Object.freeze(${typescriptValue(limits.json)} as const);\n\n${renderedContent}\n\n${renderedSourceVersions}\n\n${renderedMetadata}\n\n${renderedSnapshot}\n\n${renderedContentV2}\n`;
}

const generated = `// biome-ignore-all format: generated source\n${renderGeneratedSource()}`;
const generatedInventoryGo = renderHomebrewInventoryGoSource(repositoryRoot);
const generatedDependencyPlan = renderHomebrewDependencyPlanBindings(
  readSource(sourcePaths.dependencyPlan).json,
  readSource(sourcePaths.dependencyPlanV2).json,
  readSource(sourcePaths.dependencyPlanV3).json,
);
const generatedEnrollmentCommitment = renderEnrollmentCommitmentBindings(
  readSource(sourcePaths.enrollmentCommitmentLimits).json,
  readSource(sourcePaths.enrollmentCommitmentSchema).json,
);
const generatedEnrollmentCommitmentV2 = renderEnrollmentCommitmentV2Bindings(
  readSource(sourcePaths.enrollmentCommitmentV2Limits).json,
  readSource(sourcePaths.enrollmentCommitmentV2Schema).json,
);
const generatedEnrollmentRecord = renderDeviceEnrollmentRecordBindings(
  readSource(sourcePaths.enrollmentRecordSchema).json,
);
const generatedContainmentReport = renderHomebrewContainmentReportBindings(
  readSource(sourcePaths.containmentReportLimits).json,
  readSource(sourcePaths.containmentReportSchema).json,
);
const generatedOperation = renderOperationBindings(
  readSource(sourcePaths.commandLimits).json,
  readSource(sourcePaths.operationOutputLimits).json,
  readSource(sourcePaths.operationTransportLimits).json,
  readSource(sourcePaths.operationSchema).json,
  readSource(sourcePaths.operationOutputSummarySchema).json,
);
const generatedPolicy = {
  typescript: renderPolicyConstants("typescript"),
  swift: renderPolicyConstants("swift"),
  go: renderPolicyConstants("go"),
};
const generatedBrowserAuth = renderBrowserAuthLimitBindings(
  readSource(sourcePaths.browserAuthLimits).json,
);
const generatedWave4Auth = {
  deviceAuthenticationV1: renderWave4AuthLimitBindings(
    readSource(sourcePaths.deviceAuthenticationLimits).json,
    {
      typescript: "deviceAuthenticationLimitsV1",
      swift: "DeviceAuthenticationLimitsV1",
      go: "DeviceAuthenticationV1",
    },
  ),
  deviceLifecycleV1: renderWave4AuthLimitBindings(
    readSource(sourcePaths.deviceLifecycleLimits).json,
    {
      typescript: "deviceLifecycleLimitsV1",
      swift: "DeviceLifecycleLimitsV1",
      go: "DeviceLifecycleV1",
    },
  ),
  accessControl: renderWave4AuthLimitBindings(readSource(sourcePaths.accessControlLimits).json, {
    typescript: "accessControlLimitsV1",
    swift: "AccessControlLimitsV1",
    go: "AccessControlV1",
    goPackage: "accesscontrol",
  }),
  email: renderWave4AuthLimitBindings(readSource(sourcePaths.emailLimits).json, {
    typescript: "emailLimitsV1",
    swift: "EmailLimitsV1",
    go: "EmailV1",
    goPackage: "email",
  }),
  emailMagicLink: renderWave4AuthLimitBindings(readSource(sourcePaths.emailMagicLinkLimits).json, {
    typescript: "emailMagicLinkLimitsV1",
    swift: "EmailMagicLinkLimitsV1",
    go: "EmailMagicLinkV1",
  }),
  accountDriven: renderWave4AuthLimitBindings(readSource(sourcePaths.accountDrivenLimits).json, {
    typescript: "accountDrivenLimitsV1",
    swift: "AccountDrivenLimitsV1",
    go: "AccountDrivenV1",
    goPackage: "accountdriven",
  }),
  oidc: renderWave4AuthLimitBindings(readSource(sourcePaths.oidcLimits).json, {
    typescript: "oidcLimitsV1",
    swift: "OIDCLimitsV1",
    go: "OIDCV1",
  }),
  retentionMaintenance: renderWave4AuthLimitBindings(
    readSource(sourcePaths.retentionMaintenanceLimits).json,
    {
      typescript: "retentionMaintenanceLimitsV1",
      swift: "RetentionMaintenanceLimitsV1",
      go: "RetentionMaintenanceV1",
      goPackage: "maintenance",
    },
  ),
  homebrewContainmentRuntime: renderWave4AuthLimitBindings(
    readSource(sourcePaths.homebrewContainmentRuntimeLimits).json,
    {
      typescript: "homebrewContainmentRuntimeLimitsV1",
      swift: "HomebrewContainmentRuntimeLimitsV1",
      go: "HomebrewContainmentRuntimeV1",
      goPackage: "protocol",
    },
  ),
  companionAppRuntime: renderWave4AuthLimitBindings(
    readSource(sourcePaths.companionAppRuntimeLimits).json,
    {
      typescript: "companionAppRuntimeLimitsV1",
      swift: "CompanionAppRuntimeLimitsV1",
      go: "CompanionAppRuntimeV1",
      goPackage: "protocol",
    },
  ),
  deviceEnrollmentRuntime: renderWave4AuthLimitBindings(
    readSource(sourcePaths.deviceEnrollmentRuntimeLimits).json,
    {
      typescript: "deviceEnrollmentRuntimeLimitsV1",
      swift: "DeviceEnrollmentRuntimeLimitsV1",
      go: "DeviceEnrollmentRuntimeV1",
      goPackage: "protocol",
    },
  ),
  outboxRuntime: renderWave4AuthLimitBindings(readSource(sourcePaths.outboxRuntimeLimits).json, {
    typescript: "outboxRuntimeLimitsV1",
    swift: "OutboxRuntimeLimitsV1",
    go: "OutboxRuntimeV1",
    goPackage: "protocol",
  }),
  daemonRuntime: renderWave4AuthLimitBindings(readSource(sourcePaths.daemonRuntimeLimits).json, {
    typescript: "daemonRuntimeLimitsV1",
    swift: "DaemonRuntimeLimitsV1",
    go: "DaemonRuntimeV1",
    goPackage: "protocol",
  }),
  endpointUpdateApply: renderWave4AuthLimitBindings(
    readSource(sourcePaths.endpointUpdateApplyLimits).json,
    {
      typescript: "endpointUpdateApplyLimitsV1",
      swift: "EndpointUpdateApplyLimitsV1",
      go: "EndpointUpdateApplyLimitsV1",
      goPackage: "protocol",
    },
  ),
  destructiveOSFact: renderDestructiveOSFactLimitBindings(
    readSource(sourcePaths.destructiveOSFactLimits).json,
  ),
  operationCampaign: renderWave4AuthLimitBindings(
    readSource(sourcePaths.operationCampaignLimits).json,
    {
      typescript: "operationCampaignLimitsV1",
      swift: "OperationCampaignLimitsV1",
      go: "OperationCampaignV1",
      goPackage: "protocol",
    },
  ),
};
const runtimeSurfaceStatusLimitsSource = readSource(sourcePaths.runtimeSurfaceStatusLimits).json;
const generatedRuntimeSurfaceStatusSchema = renderRuntimeSurfaceStatusSchema(
  runtimeSurfaceStatusLimitsSource,
);
const generatedRuntimeSurfaceStatus = renderRuntimeSurfaceStatusBindings(
  runtimeSurfaceStatusLimitsSource,
  JSON.parse(generatedRuntimeSurfaceStatusSchema) as JsonObject,
);
const generatedEndpointUpdate = renderEndpointUpdateBindings(
  readSource(sourcePaths.endpointUpdateLimits).json,
  readSource(sourcePaths.endpointUpdateManifest).json,
  readSource(sourcePaths.rollbackDirective).json,
  readSource(sourcePaths.endpointUpdateTrustRoots).json,
  readSource(sourcePaths.endpointUpdateRolloutLimits).json,
  readSource(sourcePaths.endpointUpdateRollout).json,
  readSource(sourcePaths.endpointUpdateDelivery).json,
);
const generatedEnrollmentResponseSigningRoots = renderEnrollmentResponseSigningRootsBindings(
  readSource(sourcePaths.enrollmentResponseSigningRoots).json,
  readSource(sourcePaths.deviceAuthenticationV2Limits).json,
  readSource(sourcePaths.endpointUpdateTrustRoots).json,
);
const generatedAgentDiagnostics = renderAgentDiagnosticsBindings(
  readSource(sourcePaths.agentDiagnosticsLimits).json,
  readSource(sourcePaths.agentDiagnosticsConfiguration).json,
);
const generatedBrewCommandTelemetry = renderBrewCommandTelemetryBindings(
  readSource(sourcePaths.brewCommandTelemetryLimits).json,
  readSource(sourcePaths.brewCommandTelemetrySchema).json,
);
const generatedBrewConfiguration = renderBrewConfigurationBindings(
  readSource(sourcePaths.brewConfigurationLimits).json,
  readSource(sourcePaths.brewConfigurationSchema).json,
);
const generatedBrewConfigurationV2 = renderBrewConfigurationV2Bindings(
  readSource(sourcePaths.brewConfigurationV2Limits).json,
  readSource(sourcePaths.brewConfigurationV2Schema).json,
);
const generatedBrewConfigurationV3 = renderBrewConfigurationV3Bindings(
  readSource(sourcePaths.brewConfigurationV3Limits).json,
  readSource(sourcePaths.brewConfigurationV3Schema).json,
);
const generatedHomebrewMirrorConfiguration = renderHomebrewMirrorConfigurationBindings(
  readSource(sourcePaths.homebrewMirrorConfigurationLimits).json,
  readSource(sourcePaths.homebrewMirrorConfigurationSchema).json,
  readSource(sourcePaths.tapOperationLimits).json,
);
const generatedHomebrewMirrorAssignment = renderHomebrewMirrorAssignmentBindings(
  readSource(sourcePaths.homebrewMirrorAssignmentLimits).json,
  readSource(sourcePaths.homebrewMirrorAssignmentSchema).json,
  readSource(sourcePaths.homebrewMirrorAssignmentReceiptSchema).json,
  readSource(sourcePaths.homebrewMirrorEffectiveReportSchema).json,
);
const generatedHomebrewMirrorArtefactAdmission = renderHomebrewMirrorArtefactAdmissionBindings(
  readSource(sourcePaths.homebrewMirrorArtefactAdmissionLimits).json,
  readSource(sourcePaths.homebrewMirrorArtefactOfferRequestSchema).json,
  readSource(sourcePaths.homebrewMirrorArtefactAdmissionSchema).json,
);
const generatedHomebrewMirrorArtefactAdmissionGrant =
  renderHomebrewMirrorArtefactAdmissionGrantBindings(
    readSource(sourcePaths.homebrewMirrorArtefactAdmissionGrantLimits).json,
    readSource(sourcePaths.homebrewMirrorArtefactAdmissionGrantSchema).json,
  );
const generatedEndpointUpdatePublishedTestVectorsSwift =
  renderEndpointUpdatePublishedTestVectorsSwift(readFileSync(sourcePaths.endpointUpdateVector));
const generatedDeviceAdmission = renderDeviceAdmissionLimitBindings(
  readSource(sourcePaths.deviceAdmissionLimits).json,
);
const generatedDeviceAuthenticationV2 = renderDeviceAuthenticationV2Bindings(
  readSource(sourcePaths.deviceAuthenticationV2Limits).json,
  readSource(sourcePaths.deviceAuthenticationV2Schema).json,
  readSource(sourcePaths.deviceEnrollmentV2Schema).json,
);
const generatedDeviceLifecycle = renderDeviceLifecycleV1Bindings(
  readSource(sourcePaths.deviceLifecycleLimits).json,
  readSource(sourcePaths.deviceLifecycleSchema).json,
);
const generatedCatalogue = renderCatalogueBindings(
  readSource(sourcePaths.catalogueLimits).json,
  readSource(sourcePaths.catalogueEntrySchema).json,
  readSource(sourcePaths.catalogueRequestSchema).json,
  readSource(sourcePaths.commandLimits).json,
);
const generatedManagedCatalogue = renderManagedCatalogueBindings(
  readSource(sourcePaths.managedCatalogueSchema).json,
);
const generatedManagedCatalogueV2 = renderManagedCatalogueBindings(
  readSource(sourcePaths.managedCatalogueV2Schema).json,
  readSource(sourcePaths.managedCatalogueSchema).json,
);
const generatedManagedCatalogueV3 = renderManagedCatalogueBindings(
  readSource(sourcePaths.managedCatalogueV3Schema).json,
  readSource(sourcePaths.managedCatalogueSchema).json,
  readSource(sourcePaths.managedCatalogueV2Schema).json,
);
const generatedManagedCatalogueV4 = renderManagedCatalogueBindings(
  readSource(sourcePaths.managedCatalogueV4Schema).json,
  readSource(sourcePaths.managedCatalogueSchema).json,
  readSource(sourcePaths.managedCatalogueV2Schema).json,
  readSource(sourcePaths.managedCatalogueV3Schema).json,
);
const generatedAppObservation = renderAppObservationReceiptsBindings(
  readSource(sourcePaths.appObservationLimits).json,
  readSource(sourcePaths.appObservationSchema).json,
  readSource(sourcePaths.appObservationSchemaV2).json,
);
const generatedDefinitionFiles = renderDefinitionFilesBindings(
  readSource(sourcePaths.definitionFilesLimits).json,
  readSource(sourcePaths.definitionFilesSchema).json,
);
const generatedScriptWork = renderScriptWorkBindings({
  limits: readSource(sourcePaths.scriptWorkLimits).json,
  work: readSource(sourcePaths.scriptWorkSchema).json,
  run: readSource(sourcePaths.scriptWorkRunSchema).json,
  status: readSource(sourcePaths.scriptWorkStatusSchema).json,
});
const generatedUbuntuSecurityUpdate = renderUbuntuSecurityUpdateBindings({
  limits: readSource(sourcePaths.ubuntuSecurityUpdateLimits).json,
  request: readSource(sourcePaths.ubuntuSecurityUpdateRequestSchema).json,
  status: readSource(sourcePaths.ubuntuSecurityUpdateStatusSchema).json,
  result: readSource(sourcePaths.ubuntuSecurityUpdateResultSchema).json,
});
const generatedCompanionNotices = renderCompanionNoticesBindings(
  readSource(sourcePaths.companionNoticesLimits).json,
  readSource(sourcePaths.companionNoticesSchema).json,
);
const generatedReport = renderWave4AuthLimitBindings(readSource(sourcePaths.reportLimits).json, {
  typescript: "reportLimitsV1",
  swift: "ReportLimitsV1",
  go: "ReportV1",
  goPackage: "report",
});
const vectorCopies = {
  [vectorOutputs.golden]: readFileSync(sourcePaths.golden),
  [vectorOutputs.goldenV2]: readFileSync(sourcePaths.goldenV2),
  [vectorOutputs.appObservation]: readFileSync(sourcePaths.appObservationVector),
  [vectorOutputs.appObservationV2]: readFileSync(sourcePaths.appObservationVectorV2),
  [vectorOutputs.definitionFiles]: readFileSync(sourcePaths.definitionFilesVector),
  [vectorOutputs.scriptWork]: readFileSync(sourcePaths.scriptWorkVector),
  [vectorOutputs.ubuntuSecurityUpdate]: readFileSync(sourcePaths.ubuntuSecurityUpdateVector),
  [vectorOutputs.companionNotices]: readFileSync(sourcePaths.companionNoticesVector),
  [vectorOutputs.managedCatalogue]: readFileSync(sourcePaths.managedCatalogueVector),
  [vectorOutputs.managedCatalogueV2]: readFileSync(sourcePaths.managedCatalogueV2Vector),
  [vectorOutputs.managedCatalogueV3]: readFileSync(sourcePaths.managedCatalogueV3Vector),
  [vectorOutputs.managedCatalogueV4]: readFileSync(sourcePaths.managedCatalogueV4Vector),
  ...Object.fromEntries(
    [
      "valid/effective-policy-v5.json",
      "valid/managed-script-result-v1.json",
      "invalid/managed-script-v1.json",
    ].map((source) => [
      resolve(typescriptRoot, "vectors", basename(source)),
      readFileSync(resolve(repositoryRoot, "vectors", source)),
    ]),
  ),
  [vectorOutputs.runtimeSurfaceStatus]: readFileSync(sourcePaths.runtimeSurfaceStatus),
  [vectorOutputs.runtimeSurfaceStatusInvalid]: readFileSync(
    sourcePaths.runtimeSurfaceStatusInvalid,
  ),
  [vectorOutputs.dependencyPlan]: readFileSync(sourcePaths.dependencyPlanVector),
  [vectorOutputs.dependencyPlanV2]: readFileSync(sourcePaths.dependencyPlanVectorV2),
  [vectorOutputs.dependencyPlanV3]: readFileSync(sourcePaths.dependencyPlanVectorV3),
  [vectorOutputs.enrollmentCommitment]: readFileSync(sourcePaths.enrollmentCommitmentVector),
  [vectorOutputs.enrollmentRecord]: readFileSync(sourcePaths.enrollmentRecordVector),
  [vectorOutputs.enrollmentCommitmentV2]: readFileSync(sourcePaths.enrollmentCommitmentV2Vector),
  [vectorOutputs.enrollmentSuccessors]: readFileSync(sourcePaths.enrollmentSuccessorsVector),
  [vectorOutputs.containmentReport]: readFileSync(sourcePaths.containmentReportVector),
  [vectorOutputs.operationOffer]: readFileSync(sourcePaths.operationOfferVector),
  [vectorOutputs.commandResult]: readFileSync(sourcePaths.commandResultVector),
  [vectorOutputs.commandResultInvalid]: readFileSync(sourcePaths.commandResultInvalid),
  [vectorOutputs.operationOutputSummary]: readFileSync(sourcePaths.operationOutputSummaryVector),
  [vectorOutputs.endpointUpdate]: readFileSync(sourcePaths.endpointUpdateVector),
  [vectorOutputs.endpointUpdateInvalid]: readFileSync(sourcePaths.endpointUpdateInvalid),
  [vectorOutputs.endpointUpdatePackageSizeBoundaries]: readFileSync(
    sourcePaths.endpointUpdatePackageSizeBoundaries,
  ),
  [vectorOutputs.endpointUpdateValidityBoundaries]: readFileSync(
    sourcePaths.endpointUpdateValidityBoundaries,
  ),
  [vectorOutputs.deviceAuthentication]: readFileSync(sourcePaths.deviceAuthentication),
  [vectorOutputs.deviceAuthenticationV2]: readFileSync(sourcePaths.deviceAuthenticationV2),
  [vectorOutputs.homebrewMirrorConfiguration]: readFileSync(
    sourcePaths.homebrewMirrorConfiguration,
  ),
  [vectorOutputs.homebrewMirrorConfigurationInvalid]: readFileSync(
    sourcePaths.homebrewMirrorConfigurationInvalid,
  ),
  [vectorOutputs.homebrewMirrorConfigurationDuplicate]: readFileSync(
    sourcePaths.homebrewMirrorConfigurationDuplicate,
  ),
  [vectorOutputs.homebrewMirrorAssignmentLifecycle]: readFileSync(
    sourcePaths.homebrewMirrorAssignmentLifecycle,
  ),
  [vectorOutputs.homebrewMirrorAssignmentLifecycleInvalid]: readFileSync(
    sourcePaths.homebrewMirrorAssignmentLifecycleInvalid,
  ),
  [vectorOutputs.homebrewMirrorAssignmentDuplicate]: readFileSync(
    sourcePaths.homebrewMirrorAssignmentDuplicate,
  ),
  [vectorOutputs.homebrewMirrorAssignmentNestedDuplicate]: readFileSync(
    sourcePaths.homebrewMirrorAssignmentNestedDuplicate,
  ),
  [vectorOutputs.homebrewMirrorAssignmentFractionalRevision]: readFileSync(
    sourcePaths.homebrewMirrorAssignmentFractionalRevision,
  ),
  [vectorOutputs.homebrewMirrorAssignmentExponentRevision]: readFileSync(
    sourcePaths.homebrewMirrorAssignmentExponentRevision,
  ),
  [vectorOutputs.homebrewMirrorAssignmentSignedRevision]: readFileSync(
    sourcePaths.homebrewMirrorAssignmentSignedRevision,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmission]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmission,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionInvalid]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionInvalid,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionDuplicate]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionDuplicate,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionFractionalRevision]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionFractionalRevision,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionNestedMember]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionNestedMember,
  ),
  [vectorOutputs.homebrewMirrorArtefactOfferRequestLeadingZeroVersion]: readFileSync(
    sourcePaths.homebrewMirrorArtefactOfferRequestLeadingZeroVersion,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrant]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrant,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrantInvalid]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrantInvalid,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrantDuplicate]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrantDuplicate,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrantFractionalTimestamp]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrantFractionalTimestamp,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrantExponentRevision]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrantExponentRevision,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrantEscapedMember]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrantEscapedMember,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrantNestedMember]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrantNestedMember,
  ),
  [vectorOutputs.homebrewMirrorArtefactAdmissionGrantLeadingZeroVersion]: readFileSync(
    sourcePaths.homebrewMirrorArtefactAdmissionGrantLeadingZeroVersion,
  ),
  [vectorOutputs.invalid]: readFileSync(sourcePaths.invalid),
  [vectorOutputs.deviceAuthenticationInvalid]: readFileSync(
    sourcePaths.deviceAuthenticationInvalid,
  ),
  [vectorOutputs.deviceAuthenticationV2Invalid]: readFileSync(
    sourcePaths.deviceAuthenticationV2Invalid,
  ),
  [vectorOutputs.deviceAuthenticationDuplicate]: readFileSync(
    sourcePaths.deviceAuthenticationDuplicate,
  ),
  [vectorOutputs.deviceEnrollmentSurrogate]: readFileSync(sourcePaths.deviceEnrollmentSurrogate),
  [vectorOutputs.preauthorisedEnrolment]: readFileSync(sourcePaths.preauthorisedEnrolment),
  [vectorOutputs.preauthorisedEnrolmentInvalid]: readFileSync(
    sourcePaths.preauthorisedEnrolmentInvalid,
  ),
  [vectorOutputs.preauthorisedClaimProofProjection]: readFileSync(
    sourcePaths.preauthorisedClaimProofProjection,
  ),
  [vectorOutputs.deviceLifecycle]: readFileSync(sourcePaths.deviceLifecycle),
  [vectorOutputs.deviceLifecycleInvalid]: readFileSync(sourcePaths.deviceLifecycleInvalid),
  [vectorOutputs.deviceLifecycleDuplicate]: readFileSync(sourcePaths.deviceLifecycleDuplicate),
  [vectorOutputs.deviceLifecycleSurrogate]: readFileSync(sourcePaths.deviceLifecycleSurrogate),
  [vectorOutputs.effectivePolicy]: readFileSync(sourcePaths.effectivePolicy),
  [vectorOutputs.effectivePolicyInvalid]: readFileSync(sourcePaths.effectivePolicyInvalid),
  [vectorOutputs.duplicate]: readFileSync(sourcePaths.duplicate),
  [vectorOutputs.surrogate]: readFileSync(sourcePaths.surrogate),
};
const invokedAsScript =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedAsScript) {
  const { syncEnrollmentSuccessorBindings } = await import("./generate-enrollment-successors.mjs");
  syncEnrollmentSuccessorBindings(repositoryRoot, process.argv.includes("--check"));
  const { syncReaderSelectionBindings } = await import("./generate-reader-selection.mjs");
  syncReaderSelectionBindings(repositoryRoot, process.argv.includes("--check"));
  const { syncEnrollmentReceiptBindings } = await import("./generate-enrollment-receipt.mjs");
  syncEnrollmentReceiptBindings(repositoryRoot, process.argv.includes("--check"));
  const { syncLinuxEnrollmentBindings } = await import("./generate-linux-enrollment.mjs");
  syncLinuxEnrollmentBindings(repositoryRoot, process.argv.includes("--check"));
  execFileSync(
    process.execPath,
    [
      resolve(typescriptRoot, "scripts/generate-script-authority.mjs"),
      ...(process.argv.includes("--check") ? ["--check"] : []),
    ],
    { stdio: "inherit" },
  );
  execFileSync(
    process.execPath,
    [
      resolve(typescriptRoot, "scripts/generate-tap-and-lock-readers.mjs"),
      ...(process.argv.includes("--check") ? ["--check"] : []),
    ],
    { stdio: "inherit" },
  );
  execFileSync(
    process.execPath,
    [
      resolve(typescriptRoot, "scripts/generate-combined-policy.mjs"),
      ...(process.argv.includes("--check") ? ["--check"] : []),
    ],
    { stdio: "inherit" },
  );
}
if (invokedAsScript && process.argv.includes("--check")) {
  if (readFileSync(outputPath, "utf8") !== generated) {
    throw new Error(`Generated package source is stale at ${outputPath}; run pnpm generate`);
  }
  if (
    readFileSync(inventoryGoOutput, "utf8") !==
    execFileSync("gofmt", [], { input: generatedInventoryGo }).toString("utf8")
  ) {
    throw new Error(
      `Generated inventory Go source is stale at ${inventoryGoOutput}; run pnpm generate`,
    );
  }
  for (const [language, path] of Object.entries(dependencyPlanOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedDependencyPlan.go }).toString("utf8")
        : generatedDependencyPlan[language as keyof typeof generatedDependencyPlan];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated dependency-plan source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(enrollmentCommitmentOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedEnrollmentCommitment.go }).toString("utf8")
        : generatedEnrollmentCommitment[language as keyof typeof generatedEnrollmentCommitment];
    if (readFileSync(path, "utf8") !== expected)
      throw new Error(
        `Generated enrollment-commitment source is stale at ${path}; run pnpm generate`,
      );
  }
  for (const [language, path] of Object.entries(enrollmentCommitmentV2Outputs)) {
    const source =
      generatedEnrollmentCommitmentV2[language as keyof typeof generatedEnrollmentCommitmentV2];
    const expected =
      language === "go" ? execFileSync("gofmt", [], { input: source }).toString("utf8") : source;
    if (readFileSync(path, "utf8") !== expected)
      throw new Error(
        `Generated enrollment-commitment v2 source is stale at ${path}; run pnpm generate`,
      );
  }
  for (const [language, path] of Object.entries(enrollmentRecordOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedEnrollmentRecord.go }).toString("utf8")
        : generatedEnrollmentRecord[language as keyof typeof generatedEnrollmentRecord];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated enrollment-record source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(containmentReportOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedContainmentReport.go }).toString("utf8")
        : generatedContainmentReport[language as keyof typeof generatedContainmentReport];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated containment-report source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(operationOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedOperation.go }).toString("utf8")
        : generatedOperation[language as keyof typeof generatedOperation];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated operation source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(policyOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedPolicy.go }).toString("utf8")
        : generatedPolicy[language as keyof typeof generatedPolicy];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated policy source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(browserAuthOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], {
            input: generatedBrowserAuth.go,
          }).toString("utf8")
        : generatedBrowserAuth[language as keyof typeof generatedBrowserAuth];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated browser-auth source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [name, outputs] of Object.entries(wave4AuthOutputs)) {
    const generated = generatedWave4Auth[name as keyof typeof generatedWave4Auth];
    for (const [language, path] of Object.entries(outputs)) {
      const expected =
        language === "go"
          ? execFileSync("gofmt", [], { input: generated.go }).toString("utf8")
          : generated[language as keyof typeof generated];
      if (readFileSync(path, "utf8") !== expected) {
        throw new Error(`Generated Wave 4 auth source is stale at ${path}; run pnpm generate`);
      }
    }
  }
  for (const [language, path] of Object.entries(runtimeSurfaceStatusOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedRuntimeSurfaceStatus.go }).toString("utf8")
        : generatedRuntimeSurfaceStatus[language as keyof typeof generatedRuntimeSurfaceStatus];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated runtime-surface status source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(endpointUpdateOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedEndpointUpdate.go }).toString("utf8")
        : generatedEndpointUpdate[language as keyof typeof generatedEndpointUpdate];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated endpoint update source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(enrollmentResponseSigningRootsOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], {
            input: generatedEnrollmentResponseSigningRoots.go,
          }).toString("utf8")
        : generatedEnrollmentResponseSigningRoots[
            language as keyof typeof generatedEnrollmentResponseSigningRoots
          ];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated enrollment response signing roots source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(agentDiagnosticsOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedAgentDiagnostics.go }).toString("utf8")
        : generatedAgentDiagnostics[language as keyof typeof generatedAgentDiagnostics];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated agent diagnostics source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(brewCommandTelemetryOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedBrewCommandTelemetry.go }).toString("utf8")
        : generatedBrewCommandTelemetry[language as keyof typeof generatedBrewCommandTelemetry];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated brew command telemetry source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [outputs, generated] of [
    [brewConfigurationOutputs, generatedBrewConfiguration],
    [brewConfigurationV2Outputs, generatedBrewConfigurationV2],
    [brewConfigurationV3Outputs, generatedBrewConfigurationV3],
  ] as const) {
    for (const [language, path] of Object.entries(outputs)) {
      const expected =
        language === "go"
          ? execFileSync("gofmt", [], { input: generated.go }).toString("utf8")
          : generated[language as keyof typeof generated];
      if (readFileSync(path, "utf8") !== expected) {
        throw new Error(
          `Generated brew configuration source is stale at ${path}; run pnpm generate`,
        );
      }
    }
  }
  for (const [language, path] of Object.entries(homebrewMirrorConfigurationOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], {
            input: generatedHomebrewMirrorConfiguration.go,
          }).toString("utf8")
        : generatedHomebrewMirrorConfiguration[
            language as keyof typeof generatedHomebrewMirrorConfiguration
          ];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated homebrew mirror configuration source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(homebrewMirrorAssignmentOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedHomebrewMirrorAssignment.go }).toString(
            "utf8",
          )
        : generatedHomebrewMirrorAssignment[
            language as keyof typeof generatedHomebrewMirrorAssignment
          ];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated homebrew mirror assignment source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(homebrewMirrorArtefactAdmissionOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], {
            input: generatedHomebrewMirrorArtefactAdmission.go,
          }).toString("utf8")
        : generatedHomebrewMirrorArtefactAdmission[
            language as keyof typeof generatedHomebrewMirrorArtefactAdmission
          ];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated homebrew mirror artefact admission source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(homebrewMirrorArtefactAdmissionGrantOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], {
            input: generatedHomebrewMirrorArtefactAdmissionGrant.go,
          }).toString("utf8")
        : generatedHomebrewMirrorArtefactAdmissionGrant[
            language as keyof typeof generatedHomebrewMirrorArtefactAdmissionGrant
          ];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated homebrew mirror artefact admission grant source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  if (
    readFileSync(endpointUpdatePublishedTestVectorsSwiftOutput, "utf8") !==
    generatedEndpointUpdatePublishedTestVectorsSwift
  ) {
    throw new Error(
      `Generated endpoint update published test vectors are stale at ${endpointUpdatePublishedTestVectorsSwiftOutput}; run pnpm generate`,
    );
  }
  for (const [, path] of Object.entries(deviceAdmissionOutputs)) {
    const expected = execFileSync("gofmt", [], { input: generatedDeviceAdmission.go }).toString(
      "utf8",
    );
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated device-admission source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(deviceAuthenticationV2Outputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], {
            input: generatedDeviceAuthenticationV2.go,
          }).toString("utf8")
        : generatedDeviceAuthenticationV2[language as keyof typeof generatedDeviceAuthenticationV2];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated device-authentication v2 source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [, path] of Object.entries(deviceLifecycleOutputs)) {
    const expected = execFileSync("gofmt", [], { input: generatedDeviceLifecycle.go }).toString(
      "utf8",
    );
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated device-lifecycle v1 source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(catalogueOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedCatalogue.go }).toString("utf8")
        : generatedCatalogue[language as keyof typeof generatedCatalogue];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated catalogue source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(appObservationOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedAppObservation.go }).toString("utf8")
        : generatedAppObservation[language as keyof typeof generatedAppObservation];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated app observation source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(definitionFilesOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedDefinitionFiles.go }).toString("utf8")
        : generatedDefinitionFiles[language as keyof typeof generatedDefinitionFiles];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated definition files source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(scriptWorkOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedScriptWork.go }).toString("utf8")
        : generatedScriptWork[language as keyof typeof generatedScriptWork];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated script work source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(ubuntuSecurityUpdateOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedUbuntuSecurityUpdate.go }).toString("utf8")
        : generatedUbuntuSecurityUpdate[language as keyof typeof generatedUbuntuSecurityUpdate];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated ubuntu security update source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(companionNoticesOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedCompanionNotices.go }).toString("utf8")
        : generatedCompanionNotices[language as keyof typeof generatedCompanionNotices];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated companion notices source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(managedCatalogueOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedManagedCatalogue.go }).toString("utf8")
        : generatedManagedCatalogue[language as keyof typeof generatedManagedCatalogue];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated managed catalogue source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [language, path] of Object.entries(managedCatalogueV2Outputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedManagedCatalogueV2.go }).toString("utf8")
        : generatedManagedCatalogueV2[language as keyof typeof generatedManagedCatalogueV2];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated managed catalogue v2 source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(managedCatalogueV3Outputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedManagedCatalogueV3.go }).toString("utf8")
        : generatedManagedCatalogueV3[language as keyof typeof generatedManagedCatalogueV3];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated managed catalogue v3 source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(managedCatalogueV4Outputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedManagedCatalogueV4.go }).toString("utf8")
        : generatedManagedCatalogueV4[language as keyof typeof generatedManagedCatalogueV4];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(
        `Generated managed catalogue v4 source is stale at ${path}; run pnpm generate`,
      );
    }
  }
  for (const [language, path] of Object.entries(reportOutputs)) {
    const expected =
      language === "go"
        ? execFileSync("gofmt", [], { input: generatedReport.go }).toString("utf8")
        : generatedReport[language as keyof typeof generatedReport];
    if (readFileSync(path, "utf8") !== expected) {
      throw new Error(`Generated report source is stale at ${path}; run pnpm generate`);
    }
  }
  for (const [path, expected] of Object.entries(vectorCopies)) {
    if (!readFileSync(path).equals(expected)) {
      throw new Error(`Generated package source is stale at ${path}; run pnpm generate`);
    }
  }
} else if (invokedAsScript) {
  mkdirSync(resolve(typescriptRoot, "vectors"), { recursive: true });
  writeFileSync(outputPath, generated);
  writeFileSync(inventoryGoOutput, generatedInventoryGo);
  execFileSync("gofmt", ["-w", inventoryGoOutput]);
  for (const [language, path] of Object.entries(dependencyPlanOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedDependencyPlan[language as keyof typeof generatedDependencyPlan]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(enrollmentCommitmentOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedEnrollmentCommitment[language as keyof typeof generatedEnrollmentCommitment],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(enrollmentCommitmentV2Outputs)) {
    writeFileSync(
      path,
      generatedEnrollmentCommitmentV2[language as keyof typeof generatedEnrollmentCommitmentV2],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(enrollmentRecordOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedEnrollmentRecord[language as keyof typeof generatedEnrollmentRecord],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(containmentReportOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedContainmentReport[language as keyof typeof generatedContainmentReport],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(operationOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedOperation[language as keyof typeof generatedOperation]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(policyOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedPolicy[language as keyof typeof generatedPolicy]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(browserAuthOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedBrowserAuth[language as keyof typeof generatedBrowserAuth]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [name, outputs] of Object.entries(wave4AuthOutputs)) {
    const generated = generatedWave4Auth[name as keyof typeof generatedWave4Auth];
    for (const [language, path] of Object.entries(outputs)) {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, generated[language as keyof typeof generated]);
      if (language === "go") execFileSync("gofmt", ["-w", path]);
    }
  }
  for (const [language, path] of Object.entries(runtimeSurfaceStatusOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedRuntimeSurfaceStatus[language as keyof typeof generatedRuntimeSurfaceStatus],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(endpointUpdateOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedEndpointUpdate[language as keyof typeof generatedEndpointUpdate]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(enrollmentResponseSigningRootsOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedEnrollmentResponseSigningRoots[
        language as keyof typeof generatedEnrollmentResponseSigningRoots
      ],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(agentDiagnosticsOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedAgentDiagnostics[language as keyof typeof generatedAgentDiagnostics],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(brewCommandTelemetryOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedBrewCommandTelemetry[language as keyof typeof generatedBrewCommandTelemetry],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [outputs, generated] of [
    [brewConfigurationOutputs, generatedBrewConfiguration],
    [brewConfigurationV2Outputs, generatedBrewConfigurationV2],
    [brewConfigurationV3Outputs, generatedBrewConfigurationV3],
  ] as const) {
    for (const [language, path] of Object.entries(outputs)) {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, generated[language as keyof typeof generated]);
      if (language === "go") execFileSync("gofmt", ["-w", path]);
    }
  }
  for (const [language, path] of Object.entries(homebrewMirrorConfigurationOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedHomebrewMirrorConfiguration[
        language as keyof typeof generatedHomebrewMirrorConfiguration
      ],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(homebrewMirrorAssignmentOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedHomebrewMirrorAssignment[language as keyof typeof generatedHomebrewMirrorAssignment],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(homebrewMirrorArtefactAdmissionOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedHomebrewMirrorArtefactAdmission[
        language as keyof typeof generatedHomebrewMirrorArtefactAdmission
      ],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(homebrewMirrorArtefactAdmissionGrantOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedHomebrewMirrorArtefactAdmissionGrant[
        language as keyof typeof generatedHomebrewMirrorArtefactAdmissionGrant
      ],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  mkdirSync(dirname(endpointUpdatePublishedTestVectorsSwiftOutput), { recursive: true });
  writeFileSync(
    endpointUpdatePublishedTestVectorsSwiftOutput,
    generatedEndpointUpdatePublishedTestVectorsSwift,
  );
  for (const [, path] of Object.entries(deviceAdmissionOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedDeviceAdmission.go);
    execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(deviceAuthenticationV2Outputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedDeviceAuthenticationV2[language as keyof typeof generatedDeviceAuthenticationV2],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [, path] of Object.entries(deviceLifecycleOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedDeviceLifecycle.go);
    execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(catalogueOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedCatalogue[language as keyof typeof generatedCatalogue]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(appObservationOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedAppObservation[language as keyof typeof generatedAppObservation]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(definitionFilesOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedDefinitionFiles[language as keyof typeof generatedDefinitionFiles],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(scriptWorkOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedScriptWork[language as keyof typeof generatedScriptWork]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(ubuntuSecurityUpdateOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedUbuntuSecurityUpdate[language as keyof typeof generatedUbuntuSecurityUpdate],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(companionNoticesOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      generatedCompanionNotices[language as keyof typeof generatedCompanionNotices],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(managedCatalogueOutputs)) {
    writeFileSync(
      path,
      generatedManagedCatalogue[language as keyof typeof generatedManagedCatalogue],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(managedCatalogueV2Outputs)) {
    writeFileSync(
      path,
      generatedManagedCatalogueV2[language as keyof typeof generatedManagedCatalogueV2],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(managedCatalogueV3Outputs)) {
    writeFileSync(
      path,
      generatedManagedCatalogueV3[language as keyof typeof generatedManagedCatalogueV3],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(managedCatalogueV4Outputs)) {
    writeFileSync(
      path,
      generatedManagedCatalogueV4[language as keyof typeof generatedManagedCatalogueV4],
    );
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [language, path] of Object.entries(reportOutputs)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, generatedReport[language as keyof typeof generatedReport]);
    if (language === "go") execFileSync("gofmt", ["-w", path]);
  }
  for (const [path, content] of Object.entries(vectorCopies)) writeFileSync(path, content);
}
