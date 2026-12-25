import Foundation
import XCTest

@testable import BrewMDMProtocol

final class CatalogueProtocolTests: XCTestCase {
    private let userID = "11111111-1111-4111-8111-111111111111"
    private let requestID = "22222222-2222-4222-8222-222222222222"
    private let deviceID = "44444444-4444-4444-8444-444444444444"

    func testEntryRejectsCaskSelfInstallAndUTF8Overflow() {
        let entry = CatalogueEntryV1(
            identity: "homebrew/core/ripgrep",
            kind: .formula,
            displayName: "ripgrep",
            description: nil,
            homepage: nil,
            availableVersion: nil,
            required: false,
            selfInstallable: true,
            selfInstallUnavailableReason: nil
        )
        XCTAssertTrue(CatalogueProtocolV1.valid(entry))
        XCTAssertFalse(
            CatalogueProtocolV1.valid(
                CatalogueEntryV1(
                    identity: entry.identity,
                    kind: .cask,
                    displayName: entry.displayName,
                    description: entry.description,
                    homepage: entry.homepage,
                    availableVersion: entry.availableVersion,
                    required: entry.required,
                    selfInstallable: true,
                    selfInstallUnavailableReason: nil
                )))
        XCTAssertFalse(
            CatalogueProtocolV1.valid(
                CatalogueEntryV1(
                    identity: entry.identity,
                    kind: entry.kind,
                    displayName: String(repeating: "é", count: CatalogueLimitsV1.displayNameUtf8BytesMaximum),
                    description: entry.description,
                    homepage: entry.homepage,
                    availableVersion: entry.availableVersion,
                    required: entry.required,
                    selfInstallable: entry.selfInstallable,
                    selfInstallUnavailableReason: entry.selfInstallUnavailableReason
                )))
    }

    func testRequestEnforcesLifecycleAndDeviceLocalBounds() {
        let request = CatalogueRequestV1(
            requestId: requestID,
            kind: .formula,
            identity: "homebrew/core/ripgrep",
            creator: .consoleUser(userId: userID),
            justification: "Needed for repository searches.",
            state: .pending,
            createdAt: 1_700_000_000,
            stateChangedAt: 1_700_000_000,
            stateChangedByUserId: nil,
            rejectionReason: nil,
            proposedPolicyRevisionId: nil
        )
        XCTAssertTrue(CatalogueProtocolV1.valid(request))
        XCTAssertFalse(
            CatalogueProtocolV1.valid(
                CatalogueRequestV1(
                    requestId: request.requestId,
                    kind: request.kind,
                    identity: request.identity,
                    creator: request.creator,
                    justification: request.justification,
                    state: .approved,
                    createdAt: request.createdAt,
                    stateChangedAt: request.stateChangedAt,
                    stateChangedByUserId: nil,
                    rejectionReason: nil,
                    proposedPolicyRevisionId: nil
                )))
        XCTAssertFalse(
            CatalogueProtocolV1.valid(
                CatalogueRequestV1(
                    requestId: request.requestId,
                    kind: request.kind,
                    identity: request.identity,
                    creator: .deviceSelfService(
                        deviceId: deviceID,
                        localUser: CatalogueLocalMacOSUserV1(uid: 0, auditSessionId: 1)
                    ),
                    justification: request.justification,
                    state: request.state,
                    createdAt: request.createdAt,
                    stateChangedAt: request.stateChangedAt,
                    stateChangedByUserId: nil,
                    rejectionReason: nil,
                    proposedPolicyRevisionId: nil
                )))
    }

    func testReportDefaultsRespectPublishedBounds() {
        XCTAssertGreaterThan(ReportLimitsV1.maximumWindowSeconds, 0)
        XCTAssertGreaterThanOrEqual(
            ReportLimitsV1.maximumWindowSeconds,
            ReportLimitsV1.defaultWindowSeconds
        )
        XCTAssertGreaterThanOrEqual(
            ReportLimitsV1.defaultScheduleCadenceSeconds,
            ReportLimitsV1.scheduleCadenceMinimumSeconds
        )
    }
}
