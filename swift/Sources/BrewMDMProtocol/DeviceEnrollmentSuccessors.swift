import Foundation

extension DeviceEnrollmentRecordV2 {
    /// Builds the record the server stores for a completed v2 commitment. Pass the platform and
    /// custody from that verified commitment: the class comes from the pair table and cannot be
    /// supplied. The record is a typed value with no byte form, so it has no decoder and no byte
    /// bound. It does not verify where the key lives.
    public init(platform: String, deviceIdentityCustody: String) throws {
        guard let custodyClass = enrollmentRecordV2CustodyClass(platform, deviceIdentityCustody) else {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
        self.init(platform: platform, deviceIdentityCustody: deviceIdentityCustody, deviceIdentityCustodyClass: custodyClass)
    }

    /// Reads back a stored record. Refuses any triple that is not exactly a pair-table row, so a
    /// stored class is checked and never replaced by the class its pair would give. It is mandatory on
    /// every record read back from storage.
    public init(storedPlatform: String, deviceIdentityCustody: String, deviceIdentityCustodyClass: String) throws {
        guard matchesEnrollmentRecordV2(storedPlatform, deviceIdentityCustody, deviceIdentityCustodyClass) else {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
        self.init(
            platform: storedPlatform, deviceIdentityCustody: deviceIdentityCustody,
            deviceIdentityCustodyClass: deviceIdentityCustodyClass)
    }
}

/// The platform, custody and prefix that a proposal, commitment or completion receipt repeats.
public struct DeviceCustodyTripleV2: Equatable, Sendable {
    public let platform: String
    public let deviceIdentityCustody: String
    public let homebrewPrefix: String

    public init(platform: String, deviceIdentityCustody: String, homebrewPrefix: String) {
        self.platform = platform
        self.deviceIdentityCustody = deviceIdentityCustody
        self.homebrewPrefix = homebrewPrefix
    }
}

extension DeviceEnrollmentCommitmentProtocolV2 {
    /// Validates only v2. Select the proposal revision from the held claim context.
    public static func decodePlatformPrefixProposal(_ data: Data) throws -> DeviceEnrollmentPlatformPrefixProposalV2 {
        typealias Limits = DeviceEnrollmentCommitmentV1Limits
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(Limits.ingressBytes),
                maximumNestingDepth: Int(Limits.nestingDepth), maximumNodes: Int(Limits.aggregateJsonNodes),
                exactRootObjectMemberNames: Set(["platform", "deviceIdentityCustody", "homebrewPrefix"].map { Data($0.utf8) })
            )
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                let platform = object["platform"] as? String,
                let custody = object["deviceIdentityCustody"] as? String,
                let prefix = object["homebrewPrefix"] as? String,
                custody.utf8.count <= DeviceEnrollmentCommitmentV2Limits.deviceIdentityCustodyUtf8Bytes,
                prefix.utf8.count <= Int(Limits.homebrewPrefixUtf8Bytes),
                matchesCommitmentV2Row(platform, custody, prefix)
            else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
            return DeviceEnrollmentPlatformPrefixProposalV2(platform: platform, deviceIdentityCustody: custody, homebrewPrefix: prefix)
        } catch { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
    }

    /// Validates v2 and binds the original proposal bytes, not a JSON re-encoding.
    public static func platformPrefixProposalBodyDigest(_ data: Data) throws -> String {
        _ = try decodePlatformPrefixProposal(data)
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(data)))
    }

    /// Refuses unless every triple is exactly one row of the pair table and repeats the retained
    /// claim's platform and custody. Run it before writing the signed local binding. It cannot see a
    /// missing record: the caller must pass a triple for every record its boundary requires. Equality
    /// binds a declaration; it does not verify where the key lives.
    public static func requireEqualCustody(
        claimPlatform: String, claimCustody: String, triples: [DeviceCustodyTripleV2]
    ) throws {
        guard !triples.isEmpty,
            triples.allSatisfy({ triple in
                triple.platform.utf8.elementsEqual(claimPlatform.utf8)
                    && triple.deviceIdentityCustody.utf8.elementsEqual(claimCustody.utf8)
                    && matchesCommitmentV2Row(triple.platform, triple.deviceIdentityCustody, triple.homebrewPrefix)
            })
        else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
    }
}
