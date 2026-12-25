import Foundation

public enum PolicyApplicationAcknowledgementProtocolError: Error, Equatable, Sendable { case invalidEnvelope }
public enum PolicyApplicationAcknowledgementProtocolV1 {
    public static func decode(_ data: Data) throws -> PolicyApplicationAcknowledgementV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(PolicyApplicationAcknowledgementLimitsV1.outerIngressBytes), maximumNestingDepth: Int(PolicyApplicationAcknowledgementLimitsV1.nestingDepth),
                maximumNodes: Int(PolicyApplicationAcknowledgementLimitsV1.aggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: [Data("protocolVersion".utf8), Data("effectiveRevision".utf8)])
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw PolicyApplicationAcknowledgementProtocolError.invalidEnvelope }
            let needsReason = object["outcome"] as? String == "refused" || object["outcome"] as? String == "failed"
            let keys =
                needsReason
                ? ["schemaId", "protocolVersion", "acknowledgementId", "effectiveRevision", "outcome", "reason", "occurredAt"]
                : ["schemaId", "protocolVersion", "acknowledgementId", "effectiveRevision", "outcome", "occurredAt"]
            guard Set(object.keys) == Set(keys) else { throw PolicyApplicationAcknowledgementProtocolError.invalidEnvelope }
            let value = try JSONDecoder().decode(PolicyApplicationAcknowledgementV1.self, from: data)
            guard valid(value) else { throw PolicyApplicationAcknowledgementProtocolError.invalidEnvelope }
            return value
        } catch { throw PolicyApplicationAcknowledgementProtocolError.invalidEnvelope }
    }
    public static func valid(_ value: PolicyApplicationAcknowledgementV1) -> Bool {
        guard value.schemaId == "urn:brewmdm:protocol:policy-application-acknowledgement:v1", value.protocolVersion == PolicyApplicationAcknowledgementLimitsV1.protocolVersion,
            value.effectiveRevision <= PolicyApplicationAcknowledgementLimitsV1.maximumSafeInteger, uuid(value.acknowledgementId), timestamp(value.occurredAt)
        else { return false }
        if value.outcome == .applied { return value.reason == nil }
        guard let reason = value.reason else { return false }
        return !reason.isEmpty && reason.lengthOfBytes(using: .utf8) <= PolicyApplicationAcknowledgementLimitsV1.reasonUTF8Bytes
    }
    private static func timestamp(_ value: String) -> Bool {
        let pattern = #"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:Z|[+-]([0-9]{2}):([0-9]{2}))$"#
        guard let expression = try? NSRegularExpression(pattern: pattern),
            let match = expression.firstMatch(
                in: value, range: NSRange(value.startIndex..<value.endIndex, in: value)
            ),
            match.range == NSRange(value.startIndex..<value.endIndex, in: value)
        else { return false }
        func integer(_ index: Int, default fallback: Int = 0) -> Int {
            let range = match.range(at: index)
            guard range.location != NSNotFound, let range = Range(range, in: value) else { return fallback }
            return Int(value[range]) ?? fallback
        }
        let year = integer(1)
        let month = integer(2)
        let day = integer(3)
        let hour = integer(4)
        let minute = integer(5)
        let second = integer(6)
        let offsetHour = integer(7)
        let offsetMinute = integer(8)
        guard (1...12).contains(month), hour <= 23, minute <= 59, second <= 59,
            offsetHour <= 23, offsetMinute <= 59
        else { return false }
        let leap = year.isMultiple(of: 4) && (!year.isMultiple(of: 100) || year.isMultiple(of: 400))
        let days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        return day >= 1 && day <= days[month - 1]
    }
    private static func uuid(_ value: String) -> Bool { fullyMatches(value, "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$") }
}
