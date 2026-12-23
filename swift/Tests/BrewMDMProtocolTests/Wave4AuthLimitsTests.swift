import Foundation
import XCTest
@testable import BrewMDMProtocol

final class Wave4AuthLimitsTests: XCTestCase {
    func testGeneratedBindingsMatchAuthoritativeSources() throws {
        try assertMatchesSource(
            "email-magic-link-limits.v1.json",
            generated: [
                "formatVersion": EmailMagicLinkLimitsV1.formatVersion,
                "canonicalEmailAddressUtf8Bytes": EmailMagicLinkLimitsV1.canonicalEmailAddressUtf8Bytes,
                "canonicalEmailLocalPartUtf8Bytes": EmailMagicLinkLimitsV1.canonicalEmailLocalPartUtf8Bytes,
                "canonicalEmailDomainUtf8Bytes": EmailMagicLinkLimitsV1.canonicalEmailDomainUtf8Bytes,
                "canonicalEmailDomainLabelUtf8Bytes": EmailMagicLinkLimitsV1.canonicalEmailDomainLabelUtf8Bytes,
                "bearerTokenBytes": EmailMagicLinkLimitsV1.bearerTokenBytes,
                "bearerTokenLifetimeSeconds": EmailMagicLinkLimitsV1.bearerTokenLifetimeSeconds,
                "correlationLifetimeSeconds": EmailMagicLinkLimitsV1.correlationLifetimeSeconds,
                "requestGlobalBurst": EmailMagicLinkLimitsV1.requestGlobalBurst,
                "requestGlobalRefillSeconds": EmailMagicLinkLimitsV1.requestGlobalRefillSeconds,
                "requestIdentityBurst": EmailMagicLinkLimitsV1.requestIdentityBurst,
                "requestIdentityRefillSeconds": EmailMagicLinkLimitsV1.requestIdentityRefillSeconds,
                "requestIdentityCooldownSeconds": EmailMagicLinkLimitsV1.requestIdentityCooldownSeconds,
                "confirmationBurst": EmailMagicLinkLimitsV1.confirmationBurst,
                "confirmationRefillSeconds": EmailMagicLinkLimitsV1.confirmationRefillSeconds,
                "deliveryLeaseSeconds": EmailMagicLinkLimitsV1.deliveryLeaseSeconds,
                "deliveryMaximumAttempts": EmailMagicLinkLimitsV1.deliveryMaximumAttempts,
                "deliveryRetryDelaysSeconds": EmailMagicLinkLimitsV1.deliveryRetryDelaysSeconds,
                "terminalPayloadPurgeSeconds": EmailMagicLinkLimitsV1.terminalPayloadPurgeSeconds,
            ]
        )
        try assertMatchesSource(
            "email-magic-link-v2-limits.v1.json",
            generated: [
                "formatVersion": EmailMagicLinkV2LimitsV1.formatVersion,
                "requestIngressBytes": EmailMagicLinkV2LimitsV1.requestIngressBytes,
                "confirmationIngressBytes": EmailMagicLinkV2LimitsV1.confirmationIngressBytes,
                "correlationBytes": EmailMagicLinkV2LimitsV1.correlationBytes,
                "correlationPresentationBase64urlCharacters": EmailMagicLinkV2LimitsV1.correlationPresentationBase64urlCharacters,
                "correlationLifetimeSeconds": EmailMagicLinkV2LimitsV1.correlationLifetimeSeconds,
                "confirmationCsrfTokenBytes": EmailMagicLinkV2LimitsV1.confirmationCsrfTokenBytes,
                "confirmationCsrfPresentationBase64urlCharacters": EmailMagicLinkV2LimitsV1.confirmationCsrfPresentationBase64urlCharacters,
                "confirmationCsrfLifetimeSeconds": EmailMagicLinkV2LimitsV1.confirmationCsrfLifetimeSeconds,
            ]
        )
        try assertMatchesSource(
            "invitation-limits.v1.json",
            generated: [
                "formatVersion": InvitationLimitsV1.formatVersion,
                "tokenBytes": InvitationLimitsV1.tokenBytes,
                "lifetimeSeconds": InvitationLimitsV1.lifetimeSeconds,
                "idempotencyKeyMinimumAsciiBytes": InvitationLimitsV1.idempotencyKeyMinimumAsciiBytes,
                "idempotencyKeyMaximumAsciiBytes": InvitationLimitsV1.idempotencyKeyMaximumAsciiBytes,
                "outerIngressBytes": InvitationLimitsV1.outerIngressBytes,
                "admissionGlobalBurst": InvitationLimitsV1.admissionGlobalBurst,
                "admissionGlobalRefillSeconds": InvitationLimitsV1.admissionGlobalRefillSeconds,
                "admissionGlobalCooldownSeconds": InvitationLimitsV1.admissionGlobalCooldownSeconds,
                "admissionPreResolutionBurst": InvitationLimitsV1.admissionPreResolutionBurst,
                "admissionPreResolutionRefillSeconds": InvitationLimitsV1.admissionPreResolutionRefillSeconds,
                "admissionPreResolutionCooldownSeconds": InvitationLimitsV1.admissionPreResolutionCooldownSeconds,
                "admissionPostResolutionBurst": InvitationLimitsV1.admissionPostResolutionBurst,
                "admissionPostResolutionRefillSeconds": InvitationLimitsV1.admissionPostResolutionRefillSeconds,
                "admissionPostResolutionCooldownSeconds": InvitationLimitsV1.admissionPostResolutionCooldownSeconds,
                "admissionSpendPersistenceSeconds": InvitationLimitsV1.admissionSpendPersistenceSeconds,
                "admissionPruneCadenceSeconds": InvitationLimitsV1.admissionPruneCadenceSeconds,
                "admissionPruneBatchSize": InvitationLimitsV1.admissionPruneBatchSize,
            ]
        )
        try assertMatchesSource(
            "oidc-limits.v1.json",
            generated: [
                "formatVersion": OIDCLimitsV1.formatVersion,
                "stateBytes": OIDCLimitsV1.stateBytes,
                "nonceBytes": OIDCLimitsV1.nonceBytes,
                "pkceS256VerifierMinimumAsciiBytes": OIDCLimitsV1.pkceS256VerifierMinimumAsciiBytes,
                "pkceS256VerifierMaximumAsciiBytes": OIDCLimitsV1.pkceS256VerifierMaximumAsciiBytes,
                "authorizationAttemptLifetimeSeconds": OIDCLimitsV1.authorizationAttemptLifetimeSeconds,
                "authorizationStartGlobalBurst": OIDCLimitsV1.authorizationStartGlobalBurst,
                "authorizationStartGlobalRefillMilliseconds": OIDCLimitsV1.authorizationStartGlobalRefillMilliseconds,
                "authorizationCallbackIngressBytes": OIDCLimitsV1.authorizationCallbackIngressBytes,
                "issuerUtf8Bytes": OIDCLimitsV1.issuerUtf8Bytes,
                "clientIdentifierUtf8Bytes": OIDCLimitsV1.clientIdentifierUtf8Bytes,
                "immutableSecretReferenceUtf8Bytes": OIDCLimitsV1.immutableSecretReferenceUtf8Bytes,
                "immutableSecretVersionLocatorUtf8Bytes": OIDCLimitsV1.immutableSecretVersionLocatorUtf8Bytes,
                "authorizationAttemptKeyBytes": OIDCLimitsV1.authorizationAttemptKeyBytes,
                "authorizationAttemptKeyReferenceUtf8Bytes": OIDCLimitsV1.authorizationAttemptKeyReferenceUtf8Bytes,
                "discoveryResponseIngressBytes": OIDCLimitsV1.discoveryResponseIngressBytes,
                "tokenResponseIngressBytes": OIDCLimitsV1.tokenResponseIngressBytes,
                "jwksResponseIngressBytes": OIDCLimitsV1.jwksResponseIngressBytes,
                "jwksMaximumKeys": OIDCLimitsV1.jwksMaximumKeys,
                "providerRequestTimeoutSeconds": OIDCLimitsV1.providerRequestTimeoutSeconds,
            ]
        )
        try assertMatchesSource(
            "retention-maintenance-limits.v1.json",
            generated: [
                "formatVersion": RetentionMaintenanceLimitsV1.formatVersion,
                "rawEvidenceRetentionDays": RetentionMaintenanceLimitsV1.rawEvidenceRetentionDays,
                "compactedHistoryDefaultRetentionDays": RetentionMaintenanceLimitsV1.compactedHistoryDefaultRetentionDays,
                "retentionConfigurationMinimumDays": RetentionMaintenanceLimitsV1.retentionConfigurationMinimumDays,
                "retentionConfigurationMaximumDays": RetentionMaintenanceLimitsV1.retentionConfigurationMaximumDays,
                "maintenanceCadenceMinimumSeconds": RetentionMaintenanceLimitsV1.maintenanceCadenceMinimumSeconds,
                "maintenanceCadenceMaximumSeconds": RetentionMaintenanceLimitsV1.maintenanceCadenceMaximumSeconds,
                "maintenanceBatchSizeMinimum": RetentionMaintenanceLimitsV1.maintenanceBatchSizeMinimum,
                "maintenanceBatchSizeMaximum": RetentionMaintenanceLimitsV1.maintenanceBatchSizeMaximum,
                "retentionCompactionCadenceSeconds": RetentionMaintenanceLimitsV1.retentionCompactionCadenceSeconds,
                "retentionCompactionBatchSize": RetentionMaintenanceLimitsV1.retentionCompactionBatchSize,
                "retentionDeletionCadenceSeconds": RetentionMaintenanceLimitsV1.retentionDeletionCadenceSeconds,
                "retentionDeletionBatchSize": RetentionMaintenanceLimitsV1.retentionDeletionBatchSize,
                "invitationMaintenanceCadenceSeconds": RetentionMaintenanceLimitsV1.invitationMaintenanceCadenceSeconds,
                "invitationMaintenanceBatchSize": RetentionMaintenanceLimitsV1.invitationMaintenanceBatchSize,
                "quotaMaintenanceCadenceSeconds": RetentionMaintenanceLimitsV1.quotaMaintenanceCadenceSeconds,
                "quotaMaintenanceBatchSize": RetentionMaintenanceLimitsV1.quotaMaintenanceBatchSize,
                "transientMaintenanceCadenceSeconds": RetentionMaintenanceLimitsV1.transientMaintenanceCadenceSeconds,
                "transientMaintenanceBatchSize": RetentionMaintenanceLimitsV1.transientMaintenanceBatchSize,
                "transientStateRetentionSeconds": RetentionMaintenanceLimitsV1.transientStateRetentionSeconds,
                "cursorLeaseSeconds": RetentionMaintenanceLimitsV1.cursorLeaseSeconds,
            ]
        )
    }

    private func assertMatchesSource(_ filename: String, generated: [String: Any]) throws {
        let sourceURL = repositoryRootURL().appendingPathComponent("schema/").appendingPathComponent(filename)
        let source = try JSONSerialization.jsonObject(with: Data(contentsOf: sourceURL))
        let sourceData = try JSONSerialization.data(withJSONObject: source, options: [.sortedKeys])
        let generatedData = try JSONSerialization.data(withJSONObject: generated, options: [.sortedKeys])
        XCTAssertEqual(generatedData, sourceData, filename)
    }

    private func repositoryRootURL() -> URL {
        var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while candidate.path != "/" {
            if FileManager.default.fileExists(
                atPath: candidate.appendingPathComponent("schema/email-magic-link-limits.v1.json").path
            ) {
                return candidate
            }
            candidate.deleteLastPathComponent()
        }
        preconditionFailure("repository root not found from \(#filePath)")
    }
}
