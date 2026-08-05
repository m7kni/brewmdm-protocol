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
            "invitation-limits.v1.json",
            generated: [
                "formatVersion": InvitationLimitsV1.formatVersion,
                "tokenBytes": InvitationLimitsV1.tokenBytes,
                "lifetimeSeconds": InvitationLimitsV1.lifetimeSeconds,
                "idempotencyKeyMinimumAsciiBytes": InvitationLimitsV1.idempotencyKeyMinimumAsciiBytes,
                "idempotencyKeyMaximumAsciiBytes": InvitationLimitsV1.idempotencyKeyMaximumAsciiBytes,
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
