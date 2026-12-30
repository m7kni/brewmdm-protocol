import Foundation

public enum BrewCommandTelemetryProtocolError: Error, Equatable, Sendable { case invalidEnvelope }
public enum BrewCommandTelemetryProtocolV1 {
    public static func decode(_ data: Data) throws -> BrewCommandTelemetryV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: BrewCommandTelemetryLimitsV1.outerIngressBytes, maximumNestingDepth: BrewCommandTelemetryLimitsV1.nestingDepth,
                maximumNodes: BrewCommandTelemetryLimitsV1.aggregateJsonNodes)
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                Set(object.keys) == Set(["hashRevision", "windowStartedAt", "windowEndedAt", "truncated", "counters"]), let counters = object["counters"] as? [[String: Any]],
                counters.count <= BrewCommandTelemetryLimitsV1.maximumCounterRecords
            else { throw BrewCommandTelemetryProtocolError.invalidEnvelope }
            for counter in counters {
                guard Set(counter.keys) == Set(["subcommand", "argumentShape", "invocationCount", "lastRunAt"]) else { throw BrewCommandTelemetryProtocolError.invalidEnvelope }
            }
            let value = try JSONDecoder().decode(BrewCommandTelemetryV1.self, from: data)
            guard valid(value) else { throw BrewCommandTelemetryProtocolError.invalidEnvelope }
            return value
        } catch { throw BrewCommandTelemetryProtocolError.invalidEnvelope }
    }
    public static func valid(_ value: BrewCommandTelemetryV1) -> Bool {
        guard value.hashRevision == "brewmdm.brew-command-telemetry/v1", value.counters.count <= BrewCommandTelemetryLimitsV1.maximumCounterRecords,
            let start = ISO8601DateFormatter().date(from: value.windowStartedAt), let end = ISO8601DateFormatter().date(from: value.windowEndedAt)
        else { return false }
        let seconds = end.timeIntervalSince(start)
        guard seconds >= Double(BrewCommandTelemetryLimitsV1.minimumWindowSeconds), seconds <= Double(BrewCommandTelemetryLimitsV1.maximumWindowSeconds) else { return false }
        return value.counters.allSatisfy {
            $0.invocationCount > 0 && $0.invocationCount <= BrewCommandTelemetryLimitsV1.maximumInvocationCount
                && ISO8601DateFormatter().date(from: $0.lastRunAt) != nil
        }
    }
}
