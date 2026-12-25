import Foundation

public enum LicenceEvidenceProtocolError: Error, Equatable, Sendable { case invalidProtocol }

public enum LicenceEvidenceProtocolV1 {
    private static let uuid = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    private static let identity = "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$"

    public static func decode(_ data: Data) throws -> InstallCandidateLicenceEvidenceV1 {
        let object: [String: Any]
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: InstallCandidateLicenceLimitsV1.outerIngressBytes, maximumNestingDepth: InstallCandidateLicenceLimitsV1.nestingDepth,
                maximumNodes: InstallCandidateLicenceLimitsV1.aggregateJsonNodes)
            guard let decoded = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw LicenceEvidenceProtocolError.invalidProtocol }
            object = decoded
        } catch { throw LicenceEvidenceProtocolError.invalidProtocol }
        guard exact(object, ["schemaId", "protocolVersion", "observationId", "collectedAt", "candidate", "closureComplete", "packages"]),
            let candidate = object["candidate"] as? [String: Any], exact(candidate, ["kind", "identity"]),
            let packages = object["packages"] as? [[String: Any]], !packages.isEmpty,
            packages.count <= InstallCandidateLicenceLimitsV1.packageEvidenceEntries
        else { throw LicenceEvidenceProtocolError.invalidProtocol }
        for entry in packages {
            guard exact(entry, ["package", "direct", "closureDepth", "licenceExpression"]),
                let package = entry["package"] as? [String: Any], exact(package, ["kind", "identity"])
            else { throw LicenceEvidenceProtocolError.invalidProtocol }
        }
        let value: InstallCandidateLicenceEvidenceV1
        do { value = try JSONDecoder().decode(InstallCandidateLicenceEvidenceV1.self, from: data) } catch { throw LicenceEvidenceProtocolError.invalidProtocol }
        guard value.schemaId == InstallCandidateLicenceEvidenceV1Constants.schemaId, value.protocolVersion == 1,
            match(value.observationId, uuid), validTimestamp(value.collectedAt),
            valid(value.candidate)
        else { throw LicenceEvidenceProtocolError.invalidProtocol }
        let candidateKey = key(value.candidate)
        var seen = Set<String>()
        var direct = 0
        for entry in value.packages {
            guard valid(entry.package), entry.closureDepth <= UInt64(InstallCandidateLicenceLimitsV1.maximumReportedClosureDepth) else { throw LicenceEvidenceProtocolError.invalidProtocol }
            let packageKey = key(entry.package)
            guard seen.insert(packageKey).inserted else { throw LicenceEvidenceProtocolError.invalidProtocol }
            if entry.direct {
                direct += 1
                guard entry.closureDepth == 0, packageKey == candidateKey else { throw LicenceEvidenceProtocolError.invalidProtocol }
            } else {
                guard entry.closureDepth > 0 else { throw LicenceEvidenceProtocolError.invalidProtocol }
            }
            if let expression = entry.licenceExpression {
                guard !expression.isEmpty, expression.utf8.count <= InstallCandidateLicenceLimitsV1.licenceExpressionUTF8Bytes else { throw LicenceEvidenceProtocolError.invalidProtocol }
            }
        }
        guard direct == 1 else { throw LicenceEvidenceProtocolError.invalidProtocol }
        return value
    }

    private static func valid(_ value: InstallCandidatePackageReferenceV1) -> Bool {
        (value.kind == .formula || value.kind == .cask) && value.identity.utf8.count <= InstallCandidateLicenceLimitsV1.packageIdentityUTF8Bytes && match(value.identity, identity)
    }
    private static func validTimestamp(_ value: String) -> Bool {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if formatter.date(from: value) != nil { return true }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: value) != nil
    }
    private static func key(_ value: InstallCandidatePackageReferenceV1) -> String { value.kind.rawValue + "\0" + value.identity }
    private static func exact(_ object: [String: Any], _ fields: [String]) -> Bool { Set(object.keys) == Set(fields) }
    private static func match(_ value: String, _ pattern: String) -> Bool { fullyMatches(value, pattern) }
}
