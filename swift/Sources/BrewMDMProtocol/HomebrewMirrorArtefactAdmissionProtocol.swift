import Foundation

public enum HomebrewMirrorArtefactAdmissionProtocolError: Error, Equatable, Sendable {
    case invalidEnvelope
}

/// Strict decoders and encoders for the endpoint's mirror artefact offer
/// request and the admission record (protocol batch 2026-11-29).
public enum HomebrewMirrorArtefactAdmissionProtocolV1 {
    private static let offerRequestIntegerMembers: Set<Data> = [Data("protocolVersion".utf8)]
    private static let admissionIntegerMembers: Set<Data> = [
        Data("protocolVersion".utf8), Data("assignmentRevision".utf8),
    ]

    // MARK: Decoding

    public static func decodeOfferRequest(_ data: Data) throws -> HomebrewMirrorArtefactOfferRequestV1 {
        do {
            try preflight(
                data,
                nodes: HomebrewMirrorArtefactAdmissionLimitsV1.offerRequestAggregateJsonNodes,
                fields: HomebrewMirrorArtefactAdmissionV1Schema.offerRequestFields,
                integers: offerRequestIntegerMembers
            )
            let value = try JSONDecoder().decode(HomebrewMirrorArtefactOfferRequestV1.self, from: data)
            guard valid(value) else { throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope }
            return value
        } catch {
            throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope
        }
    }

    public static func decodeAdmission(_ data: Data) throws -> HomebrewMirrorArtefactAdmissionV1 {
        do {
            try preflight(
                data,
                nodes: HomebrewMirrorArtefactAdmissionLimitsV1.admissionAggregateJsonNodes,
                fields: HomebrewMirrorArtefactAdmissionV1Schema.admissionFields,
                integers: admissionIntegerMembers
            )
            let value = try JSONDecoder().decode(HomebrewMirrorArtefactAdmissionV1.self, from: data)
            guard valid(value) else { throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope }
            return value
        } catch {
            throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope
        }
    }

    // MARK: Encoding

    public static func encode(_ value: HomebrewMirrorArtefactOfferRequestV1) throws -> Data {
        guard valid(value) else { throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope }
        return try object(
            HomebrewMirrorArtefactAdmissionV1Schema.offerRequestFields,
            [
                "schemaId": try string(value.schemaId),
                "protocolVersion": String(value.protocolVersion),
                "operationId": try string(value.operationId),
                "deliveryAttemptId": try string(value.deliveryAttemptId),
                "offerDigest": try string(value.offerDigest),
                "bottleTag": try string(value.bottleTag),
            ]
        )
    }

    public static func encode(_ value: HomebrewMirrorArtefactAdmissionV1) throws -> Data {
        guard valid(value) else { throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope }
        return try object(
            HomebrewMirrorArtefactAdmissionV1Schema.admissionFields,
            [
                "schemaId": try string(value.schemaId),
                "protocolVersion": String(value.protocolVersion),
                "operationId": try string(value.operationId),
                "deliveryAttemptId": try string(value.deliveryAttemptId),
                "offerDigest": try string(value.offerDigest),
                "materialisationJobId": try string(value.materialisationJobId),
                "materialisationJobDigest": try string(value.materialisationJobDigest),
                "assignmentId": try string(value.assignmentId),
                "assignmentRevision": String(value.assignmentRevision),
                "assignmentDigest": try string(value.assignmentDigest),
                "materialisationPlanId": try string(value.materialisationPlanId),
                "materialisationPlanDigest": try string(value.materialisationPlanDigest),
                "formulaName": try string(value.formulaName),
                "bottleTag": try string(value.bottleTag),
                "artefactSha256": try string(value.artefactSha256),
                "mirrorUrl": try string(value.mirrorUrl),
            ]
        )
    }

    // MARK: Validation

    public static func valid(_ value: HomebrewMirrorArtefactOfferRequestV1) -> Bool {
        value.schemaId == HomebrewMirrorArtefactAdmissionV1Schema.offerRequestID
            && value.protocolVersion == HomebrewMirrorArtefactAdmissionLimitsV1.protocolVersion
            && validUUID(value.operationId)
            && validUUID(value.deliveryAttemptId)
            && validDigest(value.offerDigest)
            && validBottleTag(value.bottleTag)
    }

    public static func valid(_ value: HomebrewMirrorArtefactAdmissionV1) -> Bool {
        value.schemaId == HomebrewMirrorArtefactAdmissionV1Schema.admissionID
            && value.protocolVersion == HomebrewMirrorArtefactAdmissionLimitsV1.protocolVersion
            && validUUID(value.operationId)
            && validUUID(value.deliveryAttemptId)
            && validDigest(value.offerDigest)
            && validUUID(value.materialisationJobId)
            && validDigest(value.materialisationJobDigest)
            && validUUID(value.assignmentId)
            && value.assignmentRevision >= 1
            && value.assignmentRevision <= HomebrewMirrorArtefactAdmissionLimitsV1.maximumSafeInteger
            && validDigest(value.assignmentDigest)
            && validUUID(value.materialisationPlanId)
            && validDigest(value.materialisationPlanDigest)
            && validFormulaName(value.formulaName)
            && validBottleTag(value.bottleTag)
            && value.artefactSha256.utf8.count == Int(HomebrewMirrorArtefactAdmissionLimitsV1.artefactSHA256HexUTF8Bytes)
            && fullyMatches(value.artefactSha256, HomebrewMirrorArtefactAdmissionV1Schema.artefactSha256Pattern)
            && validMirrorURL(value.mirrorUrl)
    }

    /// A fully qualified formula identity within the limits file's bound.
    public static func validFormulaName(_ value: String) -> Bool {
        value.utf8.count <= Int(HomebrewMirrorArtefactAdmissionLimitsV1.formulaNameUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorArtefactAdmissionV1Schema.formulaNamePattern)
    }

    /// A Homebrew bottle tag within the limits file's bound.
    public static func validBottleTag(_ value: String) -> Bool {
        value.utf8.count <= Int(HomebrewMirrorArtefactAdmissionLimitsV1.bottleTagUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorArtefactAdmissionV1Schema.bottleTagPattern)
    }

    /// A canonical Cut 1 mirror URL that names an object (one path segment or more).
    public static func validMirrorURL(_ value: String) -> Bool {
        guard value.utf8.count <= Int(HomebrewMirrorArtefactAdmissionLimitsV1.mirrorURLUTF8Bytes),
            HomebrewMirrorConfigurationProtocolV1.validURL(value),
            value.hasPrefix("https://")
        else { return false }
        return value.dropFirst("https://".count).contains("/")
    }

    /// Whether admission answers request: same operation, delivery attempt,
    /// offer and bottle tag.
    public static func answers(
        _ request: HomebrewMirrorArtefactOfferRequestV1,
        with admission: HomebrewMirrorArtefactAdmissionV1
    ) -> Bool {
        valid(request) && valid(admission)
            && request.operationId == admission.operationId
            && request.deliveryAttemptId == admission.deliveryAttemptId
            && request.offerDigest == admission.offerDigest
            && request.bottleTag == admission.bottleTag
    }

    // MARK: Helpers

    private static func preflight(_ data: Data, nodes: UInt64, fields: [String], integers: Set<Data>) throws {
        try StrictJSONPreflight.validate(
            data,
            maximumBytes: Int(HomebrewMirrorArtefactAdmissionLimitsV1.ingressBytes),
            maximumNestingDepth: Int(HomebrewMirrorArtefactAdmissionLimitsV1.nestingDepth),
            maximumNodes: Int(nodes),
            canonicalUnsignedIntegerMemberNames: integers
        )
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            object.count == fields.count, fields.allSatisfy({ object[$0] != nil }),
            object.values.allSatisfy({ !($0 is [String: Any]) && !($0 is [Any]) && !($0 is NSNull) })
        else { throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope }
    }

    private static func validUUID(_ value: String) -> Bool {
        value.utf8.count == Int(HomebrewMirrorArtefactAdmissionLimitsV1.uuidUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorArtefactAdmissionV1Schema.uuidPattern)
    }

    private static func validDigest(_ value: String) -> Bool {
        guard value.utf8.count == Int(HomebrewMirrorArtefactAdmissionLimitsV1.sha256Base64URLUTF8Bytes),
            fullyMatches(value, HomebrewMirrorArtefactAdmissionV1Schema.sha256Base64URLPattern)
        else { return false }
        let translated =
            value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            + "="
        guard let decoded = Data(base64Encoded: translated), decoded.count == 32 else { return false }
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(decoded) == value
    }

    private static func string(_ value: String) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard let result = String(data: try encoder.encode(value), encoding: .utf8) else {
            throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope
        }
        return result
    }

    private static func object(_ fields: [String], _ values: [String: String]) throws -> Data {
        guard fields.count == values.count else {
            throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope
        }
        let body =
            try "{"
            + fields.enumerated().map { index, field in
                guard let value = values[field] else {
                    throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope
                }
                return (index == 0 ? "" : ",") + (try string(field)) + ":" + value
            }.joined() + "}"
        let data = Data(body.utf8)
        guard data.count <= Int(HomebrewMirrorArtefactAdmissionLimitsV1.ingressBytes) else {
            throw HomebrewMirrorArtefactAdmissionProtocolError.invalidEnvelope
        }
        return data
    }
}
