import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum HomebrewMirrorAssignmentProtocolError: Error, Equatable, Sendable {
    case invalidEnvelope
}

/// The identity repeated by an assignment receipt or effective report.
///
/// `assignmentDigest` is the digest of the received assignment body. It is
/// deliberately not obtained by encoding `HomebrewMirrorAssignmentV1` again.
private struct HomebrewMirrorAssignmentIdentityV1: Equatable, Sendable {
    let instanceId: String
    let assignmentId: String
    let assignmentRevision: UInt64
    let materialisationPlanId: String
    let materialisationPlanDigest: String
    let assignmentDigest: String
}

public enum HomebrewMirrorAssignmentProtocolV1 {
    private static let integerMembers: Set<Data> = [
        Data("protocolVersion".utf8), Data("assignmentRevision".utf8),
    ]
    private static let timestampPattern =
        "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$"

    // MARK: Decoding

    public static func decode(_ data: Data) throws -> HomebrewMirrorAssignmentV1 {
        try decodeAssignment(data)
    }

    public static func decodeAssignment(_ data: Data) throws -> HomebrewMirrorAssignmentV1 {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: Int(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes),
                maximumNestingDepth: Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth),
                maximumNodes: Int(HomebrewMirrorAssignmentLimitsV1.assignmentAggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: integerMembers
            )
            guard
                let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(object, HomebrewMirrorAssignmentV1Schema.assignmentFields),
                let configurationObject = object["configuration"] as? [String: Any]
            else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }

            // Generated Codable decoding is intentionally not the trust boundary:
            // validate the nested Cut 1 record through its strict decoder so nested
            // unknown members and its own bounds cannot be silently ignored.
            let configurationData = try JSONSerialization.data(withJSONObject: configurationObject)
            let strictConfiguration = try HomebrewMirrorConfigurationProtocolV1.decode(configurationData)

            let value = try JSONDecoder().decode(HomebrewMirrorAssignmentV1.self, from: data)
            guard valid(value), value.configuration == strictConfiguration else {
                throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
            }
            return value
        } catch {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
    }

    public static func decodeReceipt(_ data: Data) throws -> HomebrewMirrorAssignmentReceiptV1 {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: Int(HomebrewMirrorAssignmentLimitsV1.reportIngressBytes),
                maximumNestingDepth: Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth),
                maximumNodes: Int(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: integerMembers
            )
            guard
                let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(object, HomebrewMirrorAssignmentV1Schema.receiptFields)
            else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }

            let value = try JSONDecoder().decode(HomebrewMirrorAssignmentReceiptV1.self, from: data)
            guard valid(value) else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }
            return value
        } catch {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
    }

    public static func decodeEffectiveReport(
        _ data: Data
    ) throws -> HomebrewMirrorEffectiveReportV1 {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: Int(HomebrewMirrorAssignmentLimitsV1.reportIngressBytes),
                maximumNestingDepth: Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth),
                maximumNodes: Int(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: integerMembers
            )
            guard
                let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(object, HomebrewMirrorAssignmentV1Schema.effectiveReportFields)
            else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }

            let value = try JSONDecoder().decode(HomebrewMirrorEffectiveReportV1.self, from: data)
            guard valid(value) else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }
            return value
        } catch {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
    }

    // MARK: Encoding

    public static func encode(_ value: HomebrewMirrorAssignmentV1) throws -> Data {
        try encodeAssignment(value)
    }

    public static func encodeAssignment(_ value: HomebrewMirrorAssignmentV1) throws -> Data {
        guard valid(value) else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }
        do {
            let configuration = value.configuration
            let configurationBody =
                "{\"schemaId\":" + (try encodedJSONString(configuration.schemaId))
                + ",\"protocolVersion\":" + String(configuration.protocolVersion)
                + ",\"apiBaseURL\":" + (try encodedJSONString(configuration.apiBaseURL))
                + ",\"artifactBaseURL\":" + (try encodedJSONString(configuration.artifactBaseURL))
                + ",\"packageKind\":" + (try encodedJSONString(configuration.packageKind))
                + ",\"artifactDomainNoFallback\":" + String(configuration.artifactDomainNoFallback)
                + ",\"publicAPIFallback\":" + (try encodedJSONString(configuration.publicAPIFallback))
                + ",\"publicEgress\":" + (try encodedJSONString(configuration.publicEgress))
                + ",\"sourceBuildFallback\":" + (try encodedJSONString(configuration.sourceBuildFallback))
                + "}"
            let body = try encodedJSONObject(
                fields: HomebrewMirrorAssignmentV1Schema.assignmentFields,
                values: [
                    "schemaId": try encodedJSONString(value.schemaId),
                    "protocolVersion": String(value.protocolVersion),
                    "instanceId": try encodedJSONString(value.instanceId),
                    "assignmentId": try encodedJSONString(value.assignmentId),
                    "assignmentRevision": String(value.assignmentRevision),
                    "materialisationPlanId": try encodedJSONString(value.materialisationPlanId),
                    "materialisationPlanDigest": try encodedJSONString(value.materialisationPlanDigest),
                    "configuration": configurationBody,
                ]
            )
            let data = Data(body.utf8)
            guard data.count <= Int(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes) else {
                throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
            }
            return data
        } catch {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
    }

    public static func encode(_ value: HomebrewMirrorAssignmentReceiptV1) throws -> Data {
        try encodeReceipt(value)
    }

    public static func encodeReceipt(_ value: HomebrewMirrorAssignmentReceiptV1) throws -> Data {
        guard valid(value) else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }
        do {
            let body = try encodedJSONObject(
                fields: HomebrewMirrorAssignmentV1Schema.receiptFields,
                values: [
                    "schemaId": try encodedJSONString(value.schemaId),
                    "protocolVersion": String(value.protocolVersion),
                    "receiptId": try encodedJSONString(value.receiptId),
                    "instanceId": try encodedJSONString(value.instanceId),
                    "deviceId": try encodedJSONString(value.deviceId),
                    "assignmentId": try encodedJSONString(value.assignmentId),
                    "assignmentRevision": String(value.assignmentRevision),
                    "materialisationPlanId": try encodedJSONString(value.materialisationPlanId),
                    "materialisationPlanDigest": try encodedJSONString(value.materialisationPlanDigest),
                    "assignmentDigest": try encodedJSONString(value.assignmentDigest),
                    "retainedAt": try encodedJSONString(value.retainedAt),
                ]
            )
            let data = Data(body.utf8)
            guard data.count <= Int(HomebrewMirrorAssignmentLimitsV1.reportIngressBytes) else {
                throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
            }
            return data
        } catch {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
    }

    public static func encode(_ value: HomebrewMirrorEffectiveReportV1) throws -> Data {
        try encodeEffectiveReport(value)
    }

    public static func encodeEffectiveReport(
        _ value: HomebrewMirrorEffectiveReportV1
    ) throws -> Data {
        guard valid(value) else { throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope }
        do {
            let body = try encodedJSONObject(
                fields: HomebrewMirrorAssignmentV1Schema.effectiveReportFields,
                values: [
                    "schemaId": try encodedJSONString(value.schemaId),
                    "protocolVersion": String(value.protocolVersion),
                    "reportId": try encodedJSONString(value.reportId),
                    "instanceId": try encodedJSONString(value.instanceId),
                    "deviceId": try encodedJSONString(value.deviceId),
                    "effectiveState": try encodedJSONString(value.effectiveState.rawValue),
                    "assignmentId": try encodedJSONString(value.assignmentId),
                    "assignmentRevision": String(value.assignmentRevision),
                    "materialisationPlanId": try encodedJSONString(value.materialisationPlanId),
                    "materialisationPlanDigest": try encodedJSONString(value.materialisationPlanDigest),
                    "assignmentDigest": try encodedJSONString(value.assignmentDigest),
                    "transitionedAt": try encodedJSONString(value.transitionedAt),
                ]
            )
            let data = Data(body.utf8)
            guard data.count <= Int(HomebrewMirrorAssignmentLimitsV1.reportIngressBytes) else {
                throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
            }
            return data
        } catch {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
    }

    // MARK: Value validation

    public static func valid(_ value: HomebrewMirrorAssignmentV1) -> Bool {
        value.schemaId == HomebrewMirrorAssignmentV1Schema.assignmentID
            && value.protocolVersion == HomebrewMirrorAssignmentLimitsV1.protocolVersion
            && validUUID(value.instanceId)
            && validUUID(value.assignmentId)
            && validRevision(value.assignmentRevision)
            && validUUID(value.materialisationPlanId)
            && validDigest(value.materialisationPlanDigest)
            && HomebrewMirrorConfigurationProtocolV1.valid(value.configuration)
    }

    public static func valid(_ value: HomebrewMirrorAssignmentReceiptV1) -> Bool {
        value.schemaId == HomebrewMirrorAssignmentV1Schema.receiptID
            && value.protocolVersion == HomebrewMirrorAssignmentLimitsV1.protocolVersion
            && validUUID(value.receiptId)
            && validUUID(value.instanceId)
            && validUUID(value.deviceId)
            && validUUID(value.assignmentId)
            && validRevision(value.assignmentRevision)
            && validUUID(value.materialisationPlanId)
            && validDigest(value.materialisationPlanDigest)
            && validDigest(value.assignmentDigest)
            && validRFC3339(value.retainedAt)
    }

    public static func valid(_ value: HomebrewMirrorEffectiveReportV1) -> Bool {
        value.schemaId == HomebrewMirrorAssignmentV1Schema.effectiveReportID
            && value.protocolVersion == HomebrewMirrorAssignmentLimitsV1.protocolVersion
            && validUUID(value.reportId)
            && validUUID(value.instanceId)
            && validUUID(value.deviceId)
            && (value.effectiveState == .selected || value.effectiveState == .cleared)
            && validUUID(value.assignmentId)
            && validRevision(value.assignmentRevision)
            && validUUID(value.materialisationPlanId)
            && validDigest(value.materialisationPlanDigest)
            && validDigest(value.assignmentDigest)
            && validRFC3339(value.transitionedAt)
    }

    // MARK: Exact raw-body digest and identity helpers

    /// Hashes the exact supplied assignment response bytes. The input is not
    /// decoded, normalized, or re-encoded.
    public static func assignmentBodySHA256Base64URL(_ body: Data) -> String {
        let digest = Data(BrewMDMCryptoSHA256.hash(data: body))
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(digest)
    }

    public static func assignmentBodyDigest(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    public static func assignmentDigest(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    /// Computes the exact-body digest for an assignment-sized ingress body.
    /// This helper does not decode or re-encode the body.
    public static func computeAssignmentDigest(_ body: Data) throws -> String {
        guard body.count <= Int(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes) else {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
        return assignmentBodySHA256Base64URL(body)
    }

    public static func verifyAssignmentDigest(_ body: Data, digest: String) -> Bool {
        body.count <= Int(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes)
            && validDigest(digest) && assignmentBodySHA256Base64URL(body) == digest
    }

    // Cross-language helper spellings are kept as thin aliases so consumers can
    // use the same identity/digest vocabulary on every generated surface.
    public static func hashHomebrewMirrorAssignmentBodyV1(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    public static func assignmentBodySHA256Base64URLV1(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    public static func assignmentBodyDigestV1(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    public static func assignmentDigestV1(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    public static func homebrewMirrorAssignmentBodyDigestV1(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    public static func computeHomebrewMirrorAssignmentDigestV1(_ body: Data) throws -> String {
        try computeAssignmentDigest(body)
    }

    public static func verifyHomebrewMirrorAssignmentDigestV1(
        _ body: Data,
        digest: String
    ) -> Bool {
        verifyAssignmentDigest(body, digest: digest)
    }

    public static func homebrewMirrorAssignmentBodySHA256Base64URLV1(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    public static func homebrewMirrorAssignmentDigestV1(_ body: Data) -> String {
        assignmentBodySHA256Base64URL(body)
    }

    private static func identity(
        of assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String
    ) -> HomebrewMirrorAssignmentIdentityV1 {
        HomebrewMirrorAssignmentIdentityV1(
            instanceId: assignment.instanceId,
            assignmentId: assignment.assignmentId,
            assignmentRevision: assignment.assignmentRevision,
            materialisationPlanId: assignment.materialisationPlanId,
            materialisationPlanDigest: assignment.materialisationPlanDigest,
            assignmentDigest: assignmentDigest
        )
    }

    private static func identity(
        of receipt: HomebrewMirrorAssignmentReceiptV1
    ) -> HomebrewMirrorAssignmentIdentityV1 {
        HomebrewMirrorAssignmentIdentityV1(
            instanceId: receipt.instanceId,
            assignmentId: receipt.assignmentId,
            assignmentRevision: receipt.assignmentRevision,
            materialisationPlanId: receipt.materialisationPlanId,
            materialisationPlanDigest: receipt.materialisationPlanDigest,
            assignmentDigest: receipt.assignmentDigest
        )
    }

    private static func identity(
        of report: HomebrewMirrorEffectiveReportV1
    ) -> HomebrewMirrorAssignmentIdentityV1 {
        HomebrewMirrorAssignmentIdentityV1(
            instanceId: report.instanceId,
            assignmentId: report.assignmentId,
            assignmentRevision: report.assignmentRevision,
            materialisationPlanId: report.materialisationPlanId,
            materialisationPlanDigest: report.materialisationPlanDigest,
            assignmentDigest: report.assignmentDigest
        )
    }

    private static func homebrewMirrorAssignmentIdentityV1(
        _ assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String
    ) -> HomebrewMirrorAssignmentIdentityV1 {
        identity(of: assignment, assignmentDigest: assignmentDigest)
    }

    private static func homebrewMirrorAssignmentIdentityV1(
        _ receipt: HomebrewMirrorAssignmentReceiptV1
    ) -> HomebrewMirrorAssignmentIdentityV1 {
        identity(of: receipt)
    }

    private static func homebrewMirrorAssignmentIdentityV1(
        _ report: HomebrewMirrorEffectiveReportV1
    ) -> HomebrewMirrorAssignmentIdentityV1 {
        identity(of: report)
    }

    private static func sameHomebrewMirrorAssignmentIdentityV1(
        _ left: HomebrewMirrorAssignmentIdentityV1,
        _ right: HomebrewMirrorAssignmentIdentityV1
    ) -> Bool {
        left == right
    }

    public static func matchesHomebrewMirrorAssignmentIdentityV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String
    ) -> Bool {
        valid(assignment) && valid(receipt) && validDigest(assignmentDigest)
            && validUUID(expectedDeviceId) && receipt.deviceId == expectedDeviceId
            && identity(of: assignment, assignmentDigest: assignmentDigest) == identity(of: receipt)
    }

    public static func matchesHomebrewMirrorAssignmentIdentityV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String
    ) -> Bool {
        valid(assignment) && valid(report) && validDigest(assignmentDigest)
            && validUUID(expectedDeviceId) && report.deviceId == expectedDeviceId
            && identity(of: assignment, assignmentDigest: assignmentDigest) == identity(of: report)
    }

    public static func matchesAssignmentIdentityV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, receipt: receipt,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func matchesAssignmentIdentityV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, report: report,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func matchesAssignmentIdentity(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, receipt: receipt,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func matchesAssignmentIdentity(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, report: report,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func matchesAssignmentIdentity(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentBody: Data,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String
    ) -> Bool {
        guard
            let decodedAssignment = try? decodeAssignment(assignmentBody),
            decodedAssignment == assignment,
            let assignmentDigest = try? computeAssignmentDigest(assignmentBody)
        else { return false }
        return matchesAssignmentIdentity(
            assignment: assignment,
            assignmentDigest: assignmentDigest,
            receipt: receipt,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func matchesAssignmentIdentity(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentBody: Data,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String
    ) -> Bool {
        guard
            let decodedAssignment = try? decodeAssignment(assignmentBody),
            decodedAssignment == assignment,
            let assignmentDigest = try? computeAssignmentDigest(assignmentBody)
        else { return false }
        return matchesAssignmentIdentity(
            assignment: assignment,
            assignmentDigest: assignmentDigest,
            report: report,
            expectedDeviceId: expectedDeviceId
        )
    }

    /// Compares the complete assignment identity and the endpoint identity
    /// repeated by a retention receipt.
    public static func identityMatchesReceipt(
        assignment: HomebrewMirrorAssignmentV1,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String,
        assignmentDigest: String
    ) -> Bool {
        valid(assignment) && valid(receipt)
            && validUUID(expectedDeviceId)
            && receipt.deviceId == expectedDeviceId
            && validDigest(assignmentDigest)
            && identity(of: assignment, assignmentDigest: assignmentDigest) == identity(of: receipt)
    }

    /// Compares the complete assignment identity and the endpoint identity
    /// repeated by an effective-state report.
    public static func identityMatchesEffectiveReport(
        assignment: HomebrewMirrorAssignmentV1,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String,
        assignmentDigest: String
    ) -> Bool {
        valid(assignment) && valid(report)
            && validUUID(expectedDeviceId)
            && report.deviceId == expectedDeviceId
            && validDigest(assignmentDigest)
            && identity(of: assignment, assignmentDigest: assignmentDigest) == identity(of: report)
    }

    public static func homebrewMirrorAssignmentIdentityMatchesReceiptV1(
        assignment: HomebrewMirrorAssignmentV1,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String,
        assignmentDigest: String
    ) -> Bool {
        identityMatchesReceipt(
            assignment: assignment,
            receipt: receipt,
            expectedDeviceId: expectedDeviceId,
            assignmentDigest: assignmentDigest
        )
    }

    public static func homebrewMirrorAssignmentIdentityMatchesReceiptV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, receipt: receipt,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func homebrewMirrorAssignmentIdentityMatchesEffectiveReportV1(
        assignment: HomebrewMirrorAssignmentV1,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String,
        assignmentDigest: String
    ) -> Bool {
        identityMatchesEffectiveReport(
            assignment: assignment,
            report: report,
            expectedDeviceId: expectedDeviceId,
            assignmentDigest: assignmentDigest
        )
    }

    public static func homebrewMirrorAssignmentIdentityMatchesEffectiveReportV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, report: report,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func homebrewMirrorAssignmentIdentityMatchesV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, receipt: receipt,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func homebrewMirrorAssignmentIdentityMatchesV1(
        assignment: HomebrewMirrorAssignmentV1,
        assignmentDigest: String,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceId: String
    ) -> Bool {
        matchesHomebrewMirrorAssignmentIdentityV1(
            assignment: assignment, assignmentDigest: assignmentDigest, report: report,
            expectedDeviceId: expectedDeviceId
        )
    }

    public static func homebrewMirrorAssignmentReceiptIdentityMatchesV1(
        receipt: HomebrewMirrorAssignmentReceiptV1,
        assignment: HomebrewMirrorAssignmentV1,
        expectedDeviceId: String,
        assignmentDigest: String
    ) -> Bool {
        identityMatchesReceipt(
            assignment: assignment,
            receipt: receipt,
            expectedDeviceId: expectedDeviceId,
            assignmentDigest: assignmentDigest
        )
    }

    public static func homebrewMirrorAssignmentEffectiveReportIdentityMatchesV1(
        report: HomebrewMirrorEffectiveReportV1,
        assignment: HomebrewMirrorAssignmentV1,
        expectedDeviceId: String,
        assignmentDigest: String
    ) -> Bool {
        identityMatchesEffectiveReport(
            assignment: assignment,
            report: report,
            expectedDeviceId: expectedDeviceId,
            assignmentDigest: assignmentDigest
        )
    }

    // ID is retained in these labels as an argument-label compatibility alias
    // for consumers that use the generated protocol spelling.
    public static func identityMatchesReceipt(
        assignment: HomebrewMirrorAssignmentV1,
        receipt: HomebrewMirrorAssignmentReceiptV1,
        expectedDeviceID: String,
        assignmentDigest: String
    ) -> Bool {
        identityMatchesReceipt(
            assignment: assignment,
            receipt: receipt,
            expectedDeviceId: expectedDeviceID,
            assignmentDigest: assignmentDigest
        )
    }

    public static func identityMatchesEffectiveReport(
        assignment: HomebrewMirrorAssignmentV1,
        report: HomebrewMirrorEffectiveReportV1,
        expectedDeviceID: String,
        assignmentDigest: String
    ) -> Bool {
        identityMatchesEffectiveReport(
            assignment: assignment,
            report: report,
            expectedDeviceId: expectedDeviceID,
            assignmentDigest: assignmentDigest
        )
    }

    // MARK: Internal validation helpers

    private static func encodedJSONString(_ value: String) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let data = try encoder.encode(value)
        guard let result = String(data: data, encoding: .utf8) else {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
        return result
    }

    private static func encodedJSONObject(
        fields: [String],
        values: [String: String]
    ) throws -> String {
        guard fields.count == values.count else {
            throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
        }
        return try "{"
            + fields.enumerated().map { index, field in
                guard let encodedValue = values[field] else {
                    throw HomebrewMirrorAssignmentProtocolError.invalidEnvelope
                }
                let separator = index == 0 ? "" : ","
                return separator + (try encodedJSONString(field)) + ":" + encodedValue
            }.joined() + "}"
    }

    private static func exactKeys(_ object: [String: Any], _ expected: [String]) -> Bool {
        object.count == expected.count && expected.allSatisfy { object[$0] != nil }
    }

    private static func validRevision(_ value: UInt64) -> Bool {
        value >= 1 && value <= HomebrewMirrorAssignmentLimitsV1.maximumSafeInteger
    }

    private static func validUUID(_ value: String) -> Bool {
        value.utf8.count == Int(HomebrewMirrorAssignmentLimitsV1.uuidUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorAssignmentV1Schema.uuidPattern)
    }

    private static func validDigest(_ value: String) -> Bool {
        guard value.utf8.count == Int(HomebrewMirrorAssignmentLimitsV1.sha256Base64URLUTF8Bytes),
            fullyMatches(value, HomebrewMirrorAssignmentV1Schema.sha256Base64URLPattern)
        else { return false }

        let translated =
            value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            + "="
        guard let decoded = Data(base64Encoded: translated), decoded.count == 32 else { return false }
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(decoded) == value
    }

    private static func validRFC3339(_ value: String) -> Bool {
        guard fullyMatches(value, timestampPattern)
        else {
            return false
        }

        // Validate the calendar components explicitly. Foundation's date parsers
        // can normalize impossible dates (for example, February 30) and their
        // fractional-seconds options vary by platform.
        let bytes = Array(value.utf8)
        guard bytes.count >= 20 else { return false }
        let year = decimal(bytes, from: 0, count: 4)
        let month = decimal(bytes, from: 5, count: 2)
        let day = decimal(bytes, from: 8, count: 2)
        let hour = decimal(bytes, from: 11, count: 2)
        let minute = decimal(bytes, from: 14, count: 2)
        let second = decimal(bytes, from: 17, count: 2)
        guard let year, let month, let day, let hour, let minute, let second,
            month >= 1, month <= 12,
            day >= 1, day <= daysInMonth(year: year, month: month),
            hour <= 23, minute <= 59, second <= 59
        else { return false }
        let suffixStart: Int
        if bytes.last == 0x5A {
            suffixStart = bytes.count - 1
        } else {
            guard bytes.count >= 25 else { return false }
            suffixStart = bytes.count - 6
            guard bytes[suffixStart] == 0x2B || bytes[suffixStart] == 0x2D,
                bytes[suffixStart + 3] == 0x3A
            else { return false }
            let offsetHour =
                Int(bytes[suffixStart + 1] - 0x30) * 10
                + Int(bytes[suffixStart + 2] - 0x30)
            let offsetMinute =
                Int(bytes[suffixStart + 4] - 0x30) * 10
                + Int(bytes[suffixStart + 5] - 0x30)
            guard offsetHour <= 23, offsetMinute <= 59 else { return false }
        }
        guard suffixStart >= 19 else { return false }
        return true
    }

    private static func decimal(_ bytes: [UInt8], from start: Int, count: Int) -> Int? {
        guard start >= 0, count > 0, start + count <= bytes.count else { return nil }
        var result = 0
        for byte in bytes[start..<(start + count)] {
            guard byte >= 0x30, byte <= 0x39 else { return nil }
            result = result * 10 + Int(byte - 0x30)
        }
        return result
    }

    private static func daysInMonth(year: Int, month: Int) -> Int {
        switch month {
        case 2:
            let leap = year.isMultiple(of: 4) && (!year.isMultiple(of: 100) || year.isMultiple(of: 400))
            return leap ? 29 : 28
        case 4, 6, 9, 11:
            return 30
        default:
            return 31
        }
    }
}
