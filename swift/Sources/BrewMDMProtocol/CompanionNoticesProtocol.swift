import Foundation

/// A notice packet did not satisfy its route's wire contract.
public enum CompanionNoticesProtocolError: Error, Equatable, Sendable {
    case invalidPacket
}

/// Strict byte ingress for the four v1 display-only packets. Successful decoding
/// does not authenticate the sender or authorise an action.
public enum CompanionNoticesProtocolV1 {
    /// Decode a query request. Local-user claims still need trusted transport custody.
    public static func decodeQueryRequest(_ data: Data) throws -> CompanionNoticesQueryRequestV1 {
        let value: CompanionNoticesQueryRequestV1 = try decode(
            data, cap: requestBytes, shape: .object(["schemaVersion": .leaf, "localUser": localUserShape]),
            version: \.schemaVersion
        )
        try validateLocalUser(value.localUser)
        return value
    }

    /// Decode a complete query success, preserving literal text and list order.
    public static func decodeQueryResponse(_ data: Data) throws -> CompanionNoticesQueryResponseV1 {
        let value: CompanionNoticesQueryResponseV1 = try decode(
            data, cap: responseBytes, shape: queryResponseShape, version: \.schemaVersion
        )
        let pending = value.pendingChanges
        guard value.messages.count <= Limits.deviceMessages,
            pending.osUpdates.count <= Limits.deviceChanges,
            pending.operations.count <= Limits.deviceChanges,
            pending.osUpdateState != .notEnrolled || pending.osUpdates.isEmpty
        else { throw invalidPacket }
        for message in value.messages { try validateMessage(message) }
        try validateOSUpdates(pending.osUpdates)
        for operation in pending.operations { try validateOperation(operation) }
        return value
    }

    /// Decode a receipt request. Delivery and recipient checks belong to the service.
    public static func decodeReceiptRequest(_ data: Data) throws -> CompanionNoticesReceiptRequestV1 {
        let value: CompanionNoticesReceiptRequestV1 = try decode(
            data, cap: requestBytes,
            shape: .object([
                "schemaVersion": .leaf, "messageId": .leaf, "event": .leaf, "localUser": localUserShape,
            ]), version: \.schemaVersion
        )
        guard validUUID(value.messageId) else { throw invalidPacket }
        try validateLocalUser(value.localUser)
        return value
    }

    /// Decode a receipt success. Before applying it, compare `messageId` with the request.
    public static func decodeReceiptResponse(_ data: Data) throws -> CompanionNoticesReceiptResponseV1 {
        let value: CompanionNoticesReceiptResponseV1 = try decode(
            data, cap: responseBytes,
            shape: .object([
                "schemaVersion": .leaf,
                "receipt": .object(["messageId": .leaf, "displayedAt": .leaf, "acknowledgedAt": .nullable]),
            ]), version: \.schemaVersion
        )
        let receipt = value.receipt
        guard validUUID(receipt.messageId) else { throw invalidPacket }
        let displayed = try utcTime(receipt.displayedAt)
        if let acknowledged = receipt.acknowledgedAt {
            guard try utcTime(acknowledged) >= displayed else { throw invalidPacket }
        }
        return value
    }

    private typealias Limits = CompanionNoticesLimitsV1
    private static let requestBytes = Int(DeviceAuthenticationV2Limits.authenticationIngressBytes)
    private static let responseBytes = Int(Limits.responseBytes)
    private static let invalidPacket = CompanionNoticesProtocolError.invalidPacket
    private static let localUserShape: V4JSON.Shape = .object([
        "kind": .leaf, "uid": .leaf, "auditSessionId": .leaf,
    ])
    private static let queryResponseShape: V4JSON.Shape = .object([
        "schemaVersion": .leaf,
        "messages": .array(
            .object([
                "id": .leaf, "title": .leaf, "body": .leaf, "deadlineText": .nullable,
                "sentAt": .leaf, "expiresAt": .leaf, "displayed": .leaf, "acknowledged": .leaf,
            ])),
        "messagesTruncated": .leaf,
        "pendingChanges": .object([
            "osUpdateState": .leaf, "operationsTruncated": .leaf,
            "osUpdates": .array(
                .object([
                    "targetOsVersion": .leaf, "targetBuildVersion": .nullable, "deadlineLocal": .leaf,
                ])),
            "operations": .array(
                .object([
                    "id": .leaf, "action": .leaf, "packageKind": .leaf, "packageIdentity": .leaf,
                    "state": .leaf, "notBefore": .nullable, "expiresAt": .leaf,
                ])),
        ]),
    ])

    private static func decode<Packet: Decodable>(
        _ data: Data, cap: Int, shape: V4JSON.Shape, version: KeyPath<Packet, UInt64>
    ) throws -> Packet {
        do {
            // V4JSON runs StrictJSONPreflight on the original bytes, then checks
            // paired surrogates and ASCII names before Foundation can merge keys.
            try V4JSON.preflight(
                data, bytes: cap, depth: Int(DeviceAuthenticationV2Limits.nestingDepth),
                nodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes),
                unsigned: ["schemaVersion", "uid", "auditSessionId"]
            )
            try shape.validate(JSONSerialization.jsonObject(with: data))
            let value = try JSONDecoder().decode(Packet.self, from: data)
            guard value[keyPath: version] == Limits.formatVersion else { throw invalidPacket }
            return value
        } catch { throw invalidPacket }
    }

    private static func validateLocalUser(_ user: CatalogueLocalMacOSUserV1) throws {
        guard user.kind.utf8.elementsEqual("local-macos-user".utf8),
            (UInt64(CatalogueLimitsV1.localUserUIDMinimum)...UInt64(CatalogueLimitsV1.localUserUIDMaximum))
                .contains(user.uid),
            (Int64(CatalogueLimitsV1.localUserAuditSessionIDMinimum)...Int64(CatalogueLimitsV1.localUserAuditSessionIDMaximum))
                .contains(user.auditSessionId)
        else { throw invalidPacket }
    }

    fileprivate static func validUUID(_ value: String) -> Bool {
        fullyMatches(value, "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
            && value != "00000000-0000-0000-0000-000000000000"
    }

    private static func validText(_ value: String, within bound: UInt64) -> Bool {
        let scalars = value.unicodeScalars
        return scalars.count <= bound
            && !scalars.contains(where: { $0.value == 0 })
            && scalars.contains(where: { !$0.properties.isWhitespace })
    }

    private static func validateMessage(_ message: CompanionNoticesMessageV1) throws {
        guard validUUID(message.id),
            validText(message.title, within: Limits.titleMaximumCharacters),
            validText(message.body, within: Limits.bodyMaximumCharacters),
            message.deadlineText.map({ validText($0, within: Limits.deadlineTextMaximumCharacters) }) ?? true,
            !message.acknowledged || message.displayed,
            try utcTime(message.sentAt) < utcTime(message.expiresAt)
        else { throw invalidPacket }
    }

    private struct OSTarget: Hashable {
        let version: [Substring]
        let build: String?
    }

    private static func validateOSUpdates(_ updates: [CompanionNoticesOSUpdateV1]) throws {
        var seen: Set<OSTarget> = []
        var previousDeadline: UInt64?
        for update in updates {
            // Match the dotted ASCII grammar component by component. A valid
            // decimal component has no width limit and need not fit in UInt64.
            var version = update.targetOsVersion.split(separator: ".", omittingEmptySubsequences: false)
            guard !version.isEmpty,
                version.allSatisfy({ part in
                    guard let first = part.utf8.first else { return false }
                    return (first != 0x30 || part.utf8.count == 1)
                        && part.utf8.allSatisfy { (0x30...0x39).contains($0) }
                }), update.targetBuildVersion.map({ fullyMatches($0, "[0-9]+[A-Z][0-9]+[a-z]?") }) ?? true
            else { throw invalidPacket }
            while version.last == "0" { version.removeLast() }
            let target = OSTarget(version: version, build: update.targetBuildVersion)
            let deadline = try localSecond(update.deadlineLocal)
            guard seen.insert(target).inserted, previousDeadline.map({ $0 <= deadline }) ?? true else {
                throw invalidPacket
            }
            previousDeadline = deadline
        }
    }

    // The generated catalogue decoder keeps this qualified identity grammar private.
    private static let packageIdentityPattern =
        "[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}"

    private static func validateOperation(_ operation: CompanionNoticesOperationV1) throws {
        guard validUUID(operation.id),
            operation.packageIdentity.utf8.count <= CommandLimitsV1.packageIdentityUtf8Bytes,
            fullyMatches(operation.packageIdentity, packageIdentityPattern)
        else { throw invalidPacket }
        let expiry = try utcTime(operation.expiresAt)
        if operation.state == .scheduled {
            guard let start = operation.notBefore, try utcTime(start) < expiry else { throw invalidPacket }
        } else {
            guard operation.notBefore == nil else { throw invalidPacket }
        }
    }

    fileprivate typealias UTCTime = (second: UInt64, nanosecond: UInt32)
    private static let localTimePattern = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"

    fileprivate static func utcTime(_ value: String) throws -> UTCTime {
        guard fullyMatches(value, localTimePattern + #"(\.[0-9]{1,9})?Z"#) else { throw invalidPacket }
        let components = value.dropLast().split(separator: ".")
        let second = try localSecond(String(components[0]))
        guard components.count == 2 else { return (second, 0) }
        let fraction = components[1]
        let padded = String(fraction) + String(repeating: "0", count: 9 - fraction.utf8.count)
        guard let nanos = UInt32(padded) else { throw invalidPacket }
        return (second, nanos)
    }

    // A validated, packed YYYYMMDDHHmmss tuple preserves Gregorian clock order
    // without Date rounding, time-zone conversion, or a calendar cutover.
    private static func localSecond(_ value: String) throws -> UInt64 {
        guard fullyMatches(value, localTimePattern) else { throw invalidPacket }
        let bytes = Array(value.utf8)
        func decimal(_ range: Range<Int>) -> UInt64 {
            bytes[range].reduce(0) { $0 * 10 + UInt64($1 - 0x30) }
        }
        let year = decimal(0..<4)
        let month = decimal(5..<7)
        let day = decimal(8..<10)
        let hour = decimal(11..<13)
        let minute = decimal(14..<16)
        let second = decimal(17..<19)
        guard year != 0, (1...12).contains(month), hour < 24, minute < 60, second < 60 else {
            throw invalidPacket
        }
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
        let days: [UInt64] = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        guard (1...days[Int(month) - 1]).contains(day) else { throw invalidPacket }
        return [month, day, hour, minute, second].reduce(year) { $0 * 100 + $1 }
    }
}

/// A separately selected pending native updates response failed strict decoding.
public enum PendingNativeUpdatesProtocolError: Error, Equatable, Sendable {
    case invalidPacket
}

public enum PendingNativeUpdatesProtocolV1 {
    /// Decode a complete read response. Neither the deadline nor the process sample grants authority.
    public static func decodeResponse(_ data: Data) throws -> PendingNativeUpdatesResponseV1 {
        do {
            try V4JSON.preflight(
                data, bytes: Int(CompanionNoticesLimitsV1.responseBytes),
                depth: Int(DeviceAuthenticationV2Limits.nestingDepth),
                nodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes)
            )
            try shape.validate(JSONSerialization.jsonObject(with: data))
            let response = try JSONDecoder().decode(PendingNativeUpdatesResponseV1.self, from: data)
            guard response.schemaId.utf8.elementsEqual(PendingNativeUpdatesWireV1.schemaId.utf8),
                response.updates.count <= CompanionNoticesLimitsV1.deviceChanges
            else { throw invalidPacket }
            var seen: Set<String> = []
            var previous: (deadline: CompanionNoticesProtocolV1.UTCTime, id: String)?
            for row in response.updates {
                guard CompanionNoticesProtocolV1.validUUID(row.itemId), seen.insert(row.itemId).inserted,
                    validCatalogueText(row.title), validCatalogueText(row.targetVersion)
                else { throw invalidPacket }
                let deadline = try CompanionNoticesProtocolV1.utcTime(row.deadlineAt)
                if let previous {
                    guard previous.deadline < deadline || (previous.deadline == deadline && previous.id.utf8.lexicographicallyPrecedes(row.itemId.utf8))
                    else { throw invalidPacket }
                }
                previous = (deadline, row.itemId)
                try validateProcess(row.process)
            }
            return response
        } catch { throw invalidPacket }
    }

    private static let invalidPacket = PendingNativeUpdatesProtocolError.invalidPacket
    private static let shape: V4JSON.Shape = .object([
        "schemaId": .leaf, "state": .leaf,
        "updates": .array(
            .object([
                "itemId": .leaf, "title": .leaf, "targetVersion": .leaf, "deadlineAt": .leaf,
                "process": .object(
                    [
                        "result": .leaf, "observedAt": .leaf, "runningState": .leaf,
                    ], optional: ["observedAt", "runningState"]),
            ])),
    ])

    private static func validateProcess(_ process: PendingNativeUpdatesProcessV1) throws {
        // Shape already refused explicit nulls, so nil here means absent.
        switch process.result {
        case .observed:
            guard process.runningState != nil, let stamp = process.observedAt else { throw invalidPacket }
            _ = try CompanionNoticesProtocolV1.utcTime(stamp)
        case .stale:
            guard process.runningState == nil, let stamp = process.observedAt else { throw invalidPacket }
            _ = try CompanionNoticesProtocolV1.utcTime(stamp)
        case .unknown:
            guard process.runningState == nil, process.observedAt == nil else { throw invalidPacket }
        }
    }

    private static func validCatalogueText(_ value: String) -> Bool {
        let scalars = value.unicodeScalars
        guard let first = scalars.first, let last = scalars.last,
            !first.properties.isWhitespace, !last.properties.isWhitespace,
            value.utf8.count <= CatalogueLimitsV1.managedTextUtf8BytesMaximum
        else { return false }
        return scalars.allSatisfy { $0.value >= 0x20 && $0.value != 0x7f }
    }
}
