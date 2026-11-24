import Foundation
import XCTest

@testable import BrewMDMProtocol

final class HomebrewContainmentRuntimeLimitsTests: XCTestCase {
    func testGeneratedBindingsMatchAuthoritativeSources() throws {
        let tests: [(filename: String, generated: [String: Any])] = [
            (
                "homebrew-containment-runtime-limits.v1.json",
                [
                    "formatVersion": HomebrewContainmentRuntimeLimitsV1.formatVersion,
                    "scheduledReconciliationCadenceSeconds": HomebrewContainmentRuntimeLimitsV1.scheduledReconciliationCadenceSeconds,
                ]
            ),
            (
                "companion-app-runtime-limits.v1.json",
                [
                    "formatVersion": CompanionAppRuntimeLimitsV1.formatVersion,
                    "statusRefreshIntervalSeconds": CompanionAppRuntimeLimitsV1.statusRefreshIntervalSeconds,
                    "operationHistoryEntryCount": CompanionAppRuntimeLimitsV1.operationHistoryEntryCount,
                    "catalogueSnapshotCacheEntries": CompanionAppRuntimeLimitsV1.catalogueSnapshotCacheEntries,
                    "catalogueSnapshotCacheMaxAgeSeconds": CompanionAppRuntimeLimitsV1
                        .catalogueSnapshotCacheMaxAgeSeconds,
                    "installedVersionEntryCount": CompanionAppRuntimeLimitsV1.installedVersionEntryCount,
                    "installedVersionStringBytes": CompanionAppRuntimeLimitsV1.installedVersionStringBytes,
                    "statusTransitionEntryCount": CompanionAppRuntimeLimitsV1.statusTransitionEntryCount,
                    "statusTransitionTextBytes": CompanionAppRuntimeLimitsV1.statusTransitionTextBytes,
                ]
            ),
            (
                "device-enrollment-runtime-limits.v1.json",
                [
                    "formatVersion": DeviceEnrollmentRuntimeLimitsV1.formatVersion,
                    "enrollmentReadinessDeadlineSeconds": DeviceEnrollmentRuntimeLimitsV1.enrollmentReadinessDeadlineSeconds,
                    "enrollmentReadinessPollIntervalSeconds": DeviceEnrollmentRuntimeLimitsV1.enrollmentReadinessPollIntervalSeconds,
                ]
            ),
            (
                "outbox-runtime-limits.v1.json",
                [
                    "formatVersion": OutboxRuntimeLimitsV1.formatVersion,
                    "leaseSeconds": OutboxRuntimeLimitsV1.leaseSeconds,
                    "pollIntervalSeconds": OutboxRuntimeLimitsV1.pollIntervalSeconds,
                ]
            ),
            (
                "daemon-runtime-limits.v1.json",
                [
                    "formatVersion": DaemonRuntimeLimitsV1.formatVersion,
                    "inventoryChangeScanIntervalSeconds": DaemonRuntimeLimitsV1.inventoryChangeScanIntervalSeconds,
                    "policyRefreshMaximumAttempts": DaemonRuntimeLimitsV1.policyRefreshMaximumAttempts,
                    "policyRefreshRetryBaseSeconds": DaemonRuntimeLimitsV1.policyRefreshRetryBaseSeconds,
                    "policyRefreshRetryMaximumSeconds": DaemonRuntimeLimitsV1.policyRefreshRetryMaximumSeconds,
                ]
            ),
            (
                "endpoint-update-apply-limits.v1.json",
                [
                    "formatVersion": EndpointUpdateApplyLimitsV1.formatVersion,
                    "applyIntervalSeconds": EndpointUpdateApplyLimitsV1.applyIntervalSeconds,
                    "maximumApplyAttemptsPerManifest": EndpointUpdateApplyLimitsV1.maximumApplyAttemptsPerManifest,
                ]
            ),
            (
                "destructive-os-fact-limits.v1.json",
                [
                    "formatVersion": DestructiveOSFactLimitsV1.formatVersion,
                    "osFactMaximumAgeSeconds": DestructiveOSFactLimitsV1.osFactMaximumAgeSeconds,
                    "osFactRefreshWaitSeconds": DestructiveOSFactLimitsV1.osFactRefreshWaitSeconds,
                ]
            ),
            (
                "operation-campaign-limits.v1.json",
                [
                    "formatVersion": OperationCampaignLimitsV1.formatVersion,
                    "maximumCampaignTargets": OperationCampaignLimitsV1.maximumCampaignTargets,
                    "maximumStages": OperationCampaignLimitsV1.maximumStages,
                    "globalActiveTargetSlots": OperationCampaignLimitsV1.globalActiveTargetSlots,
                    "stagedRatioBasisPointsDenominator": OperationCampaignLimitsV1.stagedRatioBasisPointsDenominator,
                    "automaticHaltFailureRatioBasisPoints": OperationCampaignLimitsV1.automaticHaltFailureRatioBasisPoints,
                ]
            ),
        ]

        for test in tests {
            let sourceURL = repositoryRootURL()
                .appendingPathComponent("schema")
                .appendingPathComponent(test.filename)
            let source = try JSONSerialization.jsonObject(with: Data(contentsOf: sourceURL))
            let sourceData = try JSONSerialization.data(withJSONObject: source, options: [.sortedKeys])
            let generatedData = try JSONSerialization.data(
                withJSONObject: test.generated,
                options: [.sortedKeys]
            )
            XCTAssertEqual(generatedData, sourceData, test.filename)
        }
    }

    func testCompanionStatusRefreshUsesScheduledReconciliationCadence() {
        XCTAssertEqual(
            CompanionAppRuntimeLimitsV1.statusRefreshIntervalSeconds,
            HomebrewContainmentRuntimeLimitsV1.scheduledReconciliationCadenceSeconds
        )
    }

    private func repositoryRootURL() -> URL {
        var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while candidate.path != "/" {
            if FileManager.default.fileExists(
                atPath: candidate.appendingPathComponent("schema/homebrew-containment-runtime-limits.v1.json").path
            ) {
                return candidate
            }
            candidate.deleteLastPathComponent()
        }
        preconditionFailure("repository root not found from \(#filePath)")
    }
}
