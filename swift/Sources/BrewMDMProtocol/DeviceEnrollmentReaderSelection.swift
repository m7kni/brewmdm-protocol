import Foundation

extension DeviceEnrollmentCommitmentProtocolV1 {
    /// Validate the interactive 200 response. Check the held claim, reservation,
    /// occurrence and live expiry separately before using the selection.
    public static func decodeReaderSelection(_ raw: Data) throws -> DeviceEnrollmentReaderSelectionV1 {
        typealias Limits = DeviceEnrollmentCommitmentV1Limits
        typealias Selection = DeviceEnrollmentReaderSelectionV1
        do {
            try StrictJSONPreflight.validate(
                raw, maximumBytes: Int(Limits.ingressBytes),
                maximumNestingDepth: Int(Limits.nestingDepth),
                maximumNodes: Int(Limits.aggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: [Data("expiresAt".utf8)],
                exactRootObjectMemberNames: Set(Selection.members.map { Data($0.utf8) })
            )
            guard let fields = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
                let schema = fields["schemaId"] as? String,
                schema.utf8.elementsEqual(Selection.schemaID.utf8),
                let seconds = fields["expiresAt"] as? NSNumber,
                let expiry = UInt64(seconds.stringValue),
                (Limits.minimumUnixSeconds...Limits.maximumUnixSeconds).contains(expiry)
            else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            func identifier(_ key: String) throws -> String {
                guard let text = fields[key] as? String, let id = UUID(uuidString: text),
                    text.utf8.elementsEqual(id.uuidString.lowercased().utf8),
                    text != "00000000-0000-0000-0000-000000000000"
                else {
                    throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
                }
                return text
            }
            return try Selection(
                schemaId: schema, instanceId: identifier("instanceId"), claimId: identifier("claimId"),
                deviceId: identifier("deviceId"), keyId: identifier("keyId"),
                enrolmentId: identifier("enrolmentId"),
                authenticationGeneration: identifier("authenticationGeneration"),
                occurrenceId: identifier("occurrenceId"), expiresAt: expiry
            )
        } catch {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
    }
}
