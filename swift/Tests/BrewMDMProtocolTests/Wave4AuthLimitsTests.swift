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
