import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Strict V4 data codecs. These APIs do not authenticate a reader, select trust,
/// persist a revision floor, or authorize execution of any package operation.
public enum EffectivePolicyProtocolV4 {
    public static func decodeEffectivePolicyV4(
        _ data: Data, capabilities: Set<String>
    ) throws -> EffectivePolicyEnvelopeV4 {
        // Budget the ORIGINAL envelope, including ceilings and transport spelling,
        // before any decoding, inherited semantic representation or canonicalization.
        try preflight(data)
        try envelopeShape.validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV4.self, from: data)
        _ = try validatedCanonicalPayload(value, capabilities: capabilities)
        return value
    }

    public static func canonicalEffectivePolicyPayloadV4(
        _ payload: EffectivePolicyPayloadV4
    ) throws -> Data {
        guard payload.schemaRevision == "brewmdm.effective-policy/v4" else { throw invalid() }
        // Semantic reuse only. Never sign, verify or apply a weaker policy projection.
        let inherited = EffectivePolicyPayloadV2(
            schemaRevision: "brewmdm.effective-policy/v2", formulae: payload.formulae,
            casks: payload.casks, forbiddenLicences: payload.forbiddenLicences,
            forbiddenPackages: payload.forbiddenPackages, allowedTaps: payload.allowedTaps,
            administratorContact: payload.administratorContact, upgradeSafety: payload.upgradeSafety)
        try EffectivePolicyProtocolV2.validate(inherited)
        if let assignment = payload.versionLockAssignment {
            // The public V3 canonicalizer owns assignment semantics. A minimal, inert
            // semantic input avoids using the larger manifest budget or a signed V3
            // projection and does not let legacy encoding decide the V4 byte budget.
            let semanticInput = EffectivePolicyPayloadV3(
                schemaRevision: "brewmdm.effective-policy/v3", formulae: emptyRules, casks: emptyRules,
                versionLockAssignment: assignment)
            _ = try VersionLockProtocolV1.canonicalEffectivePolicyPayloadV3(semanticInput)
        }
        if let ceilings = payload.versionCeilings {
            guard !ceilings.isEmpty,
                ceilings.count <= PackageVersionOrderLimitsV1.versionCeilingsEntries
            else { throw invalid() }
            // Reuse the existing identity grammar, not a copied ceiling-only grammar.
            try EffectivePolicyProtocolV2.validate(
                EffectivePolicyPayloadV2(
                    schemaRevision: "brewmdm.effective-policy/v2", formulae: emptyRules, casks: emptyRules,
                    forbiddenPackages: ceilings.map(\.package)))
            for (index, ceiling) in ceilings.enumerated() {
                guard
                    PackageVersionOrderV1.compare(
                        kind: ceiling.package.kind.rawValue,
                        left: ceiling.maximumVersion, right: ceiling.maximumVersion
                    ).relation == .equal
                else { throw invalid() }
                if index > 0 {
                    let previous = ceilings[index - 1].package
                    let current = ceiling.package
                    let pk = Data(previous.kind.rawValue.utf8)
                    let ck = Data(current.kind.rawValue.utf8)
                    guard
                        pk.lexicographicallyPrecedes(ck)
                            || (pk == ck
                                && Data(previous.identity.utf8).lexicographicallyPrecedes(
                                    Data(current.identity.utf8)))
                    else { throw invalid() }
                }
            }
        }
        var object = try V4JSON.object(payload)
        // Synthesized Codable omits nil optionals, whereas deadlineAt is REQUIRED
        // and nullable. Restore only this known model field, never an ingress field.
        if let safety = payload.upgradeSafety {
            var so = try V4JSON.object(safety)
            so["packages"] = try safety.packages.map { entry -> [String: Any] in
                var o = try V4JSON.object(entry)
                if entry.deadlineAt == nil { o["deadlineAt"] = NSNull() }
                return o
            }
            object["upgradeSafety"] = so
        }
        let bytes = try V4JSON.canonical(object)
        guard bytes.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid() }
        return bytes
    }

    public static func buildEffectivePolicySignedBytesV4(
        _ value: EffectivePolicyEnvelopeV4, capabilities: Set<String>
    ) throws -> Data {
        _ = try validatedCanonicalPayload(value, capabilities: capabilities)
        return try V4JSON.frame([
            Data(EffectivePolicyProtocolV2.effectivePolicyDomain.utf8), Data([4]),
            V4JSON.uuid(value.instanceId), V4JSON.uuid(value.deviceId),
            V4JSON.unsigned(value.baselineRevision), V4JSON.unsigned(value.effectiveRevision),
            V4JSON.unsigned(value.signingKeyEpoch), V4JSON.unsigned(value.issuedAt),
            DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
                value.canonicalPayloadSha256,
                expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes),
            V4JSON.unsigned(value.canonicalPayloadLength),
        ])
    }

    public static func verifyEffectivePolicyV4(
        _ value: EffectivePolicyEnvelopeV4, publicKey: String, capabilities: Set<String>
    ) throws -> Bool {
        let bytes = try buildEffectivePolicySignedBytesV4(value, capabilities: capabilities)
        guard let signature = value.signatures.last else { throw invalid() }
        let key = try P256.Signing.PublicKey(
            x963Representation: DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey))
        let parsed = try P256.Signing.ECDSASignature(
            rawRepresentation: DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature))
        return key.isValidSignature(parsed, for: bytes)
    }

    private static let emptyRules = EffectivePolicyRulesV2(
        admission: .open, allowed: [], required: [], prohibited: [])

    private static func validatedCanonicalPayload(
        _ value: EffectivePolicyEnvelopeV4, capabilities: Set<String>
    ) throws -> Data {
        guard capabilities.contains(versionCeilingsEnforcementCapabilityV1),
            value.schemaId == effectivePolicySchemaIdV4, value.protocolVersion == 4,
            [value.baselineRevision, value.effectiveRevision, value.signingKeyEpoch, value.issuedAt]
                .allSatisfy({ $0 <= EffectivePolicyV2Generated.maximumSafeInteger }),
            !value.signatures.isEmpty,
            value.signatures.count <= EffectivePolicyV2Generated.maximumSignatures,
            value.signatures.last?.epoch == value.signingKeyEpoch
        else { throw invalid() }
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        for (index, signature) in value.signatures.enumerated() {
            guard signature.epoch <= EffectivePolicyV2Generated.maximumSafeInteger,
                index == 0 || value.signatures[index - 1].epoch < signature.epoch
            else { throw invalid() }
            _ = try DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature)
        }
        if let assignment = value.payload.versionLockAssignment {
            guard capabilities.contains(VersionLockProtocolV1.capability),
                assignment.effectiveRevision == value.effectiveRevision
            else { throw invalid() }
        }
        // Validate the original checksum spelling in the decoder too, not only in
        // the later signed-byte builder. Swift String equality is not byte equality.
        let declaredDigest = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            value.canonicalPayloadSha256,
            expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes)
        let canonical = try canonicalEffectivePolicyPayloadV4(value.payload)
        guard value.canonicalPayloadLength == UInt64(canonical.count),
            declaredDigest == Data(SHA256.hash(canonical))
        else { throw invalid() }
        // The complete final producer envelope includes actual JSON quoting, nullable
        // deadline, present empty arrays, signatures and header overhead. Do not budget
        // a stripped V2 payload or just the independently bounded ceiling section.
        var envelope = try V4JSON.object(value)
        envelope["payload"] = try JSONSerialization.jsonObject(with: canonical)
        try preflight(V4JSON.canonical(envelope))
        return canonical
    }

    private static func preflight(_ data: Data) throws {
        try V4JSON.preflight(
            data, bytes: EffectivePolicyV2Generated.outerIngressBytes,
            depth: EffectivePolicyV2Generated.nestingDepth,
            nodes: EffectivePolicyV2Generated.aggregateJsonNodes,
            unsigned: [
                "protocolVersion", "baselineRevision", "effectiveRevision", "signingKeyEpoch",
                "canonicalPayloadLength", "epoch", "schemaVersion", "startMinute", "endMinute",
            ],
            nullableUnsigned: ["deadlineAt"], unsignedOrString: ["issuedAt"],
            plainMemberNames: true)
    }

    private static func invalid() -> EffectivePolicyProtocolError { .invalidEnvelope }

    private static let reference: V4JSON.Shape = .object(["kind": .leaf, "identity": .leaf])
    private static let rules: V4JSON.Shape = .object([
        "admission": .leaf, "allowed": .array(.leaf), "required": .array(.leaf),
        "prohibited": .array(.leaf),
    ])
    static let payloadShape: V4JSON.Shape = .object(
        [
            "schemaRevision": .leaf, "formulae": rules, "casks": rules,
            "forbiddenLicences": .array(.leaf), "forbiddenPackages": .array(reference),
            "allowedTaps": .array(.leaf), "administratorContact": .object(["email": .leaf]),
            "upgradeSafety": .object([
                "quietHours": .object(["startMinute": .leaf, "endMinute": .leaf, "timeZone": .leaf]),
                "packages": .array(
                    .object([
                        "package": reference, "targetVersion": .leaf, "upgradeRequirementId": .leaf,
                        "deadlineAt": .nullable, "blockingBehavior": .leaf,
                        "blockingProcesses": .array(.object(["kind": .leaf, "value": .leaf])),
                    ])),
            ]),
            "versionLockAssignment": .object([
                "schemaId": .leaf, "schemaVersion": .leaf, "semantic": .leaf,
                "requiredConsumerCapability": .leaf, "effectiveRevision": .leaf,
                "manifestDigest": .leaf, "snapshotId": .leaf, "issuedAt": .leaf,
            ]),
            "versionCeilings": .array(.object(["package": reference, "maximumVersion": .leaf])),
        ],
        optional: [
            "forbiddenLicences", "forbiddenPackages", "allowedTaps", "administratorContact",
            "upgradeSafety", "versionLockAssignment", "versionCeilings",
        ])
    static let envelopeShape: V4JSON.Shape = .object([
        "schemaId": .leaf, "protocolVersion": .leaf, "instanceId": .leaf, "deviceId": .leaf,
        "baselineRevision": .leaf, "effectiveRevision": .leaf, "signingKeyEpoch": .leaf,
        "issuedAt": .leaf, "payload": payloadShape, "canonicalPayloadSha256": .leaf,
        "canonicalPayloadLength": .leaf,
        "signatures": .array(.object(["epoch": .leaf, "signature": .leaf])),
    ])
}

// New-codec-only implementation details. No legacy visibility or behavior changes.
enum V4JSON {
    indirect enum Shape: Sendable {
        case object([String: Shape], optional: Set<String> = [])
        case array(Shape)
        case leaf
        case nullable

        func validate(_ value: Any) throws {
            switch self {
            case .object(let fields, let optional):
                // Original preflight has already required ASCII decoded member names,
                // before Foundation can coalesce canonically equivalent String keys.
                guard let object = value as? [String: Any],
                    Set(object.keys).isSubset(of: Set(fields.keys)),
                    Set(fields.keys).subtracting(optional).isSubset(of: Set(object.keys))
                else { throw EffectivePolicyProtocolError.invalidJSON }
                for (key, child) in object { try fields[key]!.validate(child) }
            case .array(let element):
                guard let values = value as? [Any] else { throw EffectivePolicyProtocolError.invalidJSON }
                for value in values { try element.validate(value) }
            case .leaf:
                guard !(value is NSNull), !(value is [Any]), !(value is [String: Any])
                else { throw EffectivePolicyProtocolError.invalidJSON }
            case .nullable:
                guard !(value is [Any]), !(value is [String: Any])
                else { throw EffectivePolicyProtocolError.invalidJSON }
            }
        }
    }

    static func preflight(
        _ data: Data, bytes: Int, depth: Int, nodes: Int,
        unsigned: [String] = [], nullableUnsigned: [String] = [], unsignedOrString: [String] = [],
        plainMemberNames: Bool = false
    ) throws {
        try StrictJSONPreflight.validate(
            data, maximumBytes: bytes, maximumNestingDepth: depth, maximumNodes: nodes,
            canonicalUnsignedIntegerMemberNames: Set(unsigned.map { Data($0.utf8) }),
            canonicalNullableUnsignedIntegerMemberNames: Set(nullableUnsigned.map { Data($0.utf8) }),
            canonicalUnsignedIntegerOrStringMemberNames: Set(unsignedOrString.map { Data($0.utf8) }))
        // The shared scanner above owns grammar, duplicate decoded byte names,
        // numbers and resource budgets. This additive ORIGINAL-token pass requires
        // Unicode scalar strings and ASCII decoded MEMBER names before Foundation
        // can coalesce canonically equivalent names (for example Kelvin sign / K).
        // A string followed by optional JSON whitespace and ':' is a member name
        // in an already grammar-validated document. VALUES retain arbitrary valid
        // Unicode, including canonical-equivalent but byte-distinct spellings.
        let raw = Array(data)
        var i = 0
        while i < raw.count {
            guard raw[i] == 0x22 else {
                i += 1
                continue
            }
            i += 1
            var asciiName = true
            var escapedName = false
            while i < raw.count {
                let byte = raw[i]
                i += 1
                if byte == 0x22 { break }
                if byte != 0x5c {
                    if byte >= 0x80 { asciiName = false }
                    continue
                }
                escapedName = true
                guard i < raw.count else { throw EffectivePolicyProtocolError.invalidJSON }
                let escaped = raw[i]
                i += 1
                guard escaped == 0x75 else { continue }
                let first = try hexQuad(raw, at: i)
                i += 4
                if first > 0x7f { asciiName = false }
                if (0xd800...0xdbff).contains(first) {
                    guard i + 6 <= raw.count, raw[i] == 0x5c, raw[i + 1] == 0x75,
                        (0xdc00...0xdfff).contains(try hexQuad(raw, at: i + 2))
                    else { throw EffectivePolicyProtocolError.invalidJSON }
                    i += 6
                } else if (0xdc00...0xdfff).contains(first) {
                    throw EffectivePolicyProtocolError.invalidJSON
                }
            }
            var next = i
            while next < raw.count, [0x20, 0x09, 0x0a, 0x0d].contains(raw[next]) { next += 1 }
            if next < raw.count, raw[next] == 0x3a, !asciiName || (plainMemberNames && escapedName) {
                throw EffectivePolicyProtocolError.invalidJSON
            }
        }
    }

    private static func hexQuad(_ raw: [UInt8], at index: Int) throws -> UInt16 {
        guard index + 4 <= raw.count,
            let value = UInt16(String(decoding: raw[index..<(index + 4)], as: UTF8.self), radix: 16)
        else { throw EffectivePolicyProtocolError.invalidJSON }
        return value
    }

    static func object<T: Encodable>(_ value: T) throws -> [String: Any] {
        guard
            let object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(value))
                as? [String: Any]
        else { throw EffectivePolicyProtocolError.invalidJSON }
        return object
    }

    /// Validated fixed ASCII model keys have identical UTF-8 and RFC8785 UTF-16
    /// order. Arrays retain their semantic order. No normalization or grapheme
    /// comparison is used for string bytes, member order or authority digests.
    static func canonical(_ object: Any) throws -> Data {
        if let value = object as? String { return quote(value) }
        if object is NSNull { return Data("null".utf8) }
        if let fields = object as? [String: Any] {
            let keys = fields.keys.sorted { Data($0.utf8).lexicographicallyPrecedes(Data($1.utf8)) }
            var output = Data([0x7b])
            for (index, key) in keys.enumerated() {
                guard key.utf8.allSatisfy({ $0 < 0x80 }) else {
                    throw EffectivePolicyProtocolError.invalidJSON
                }
                if index > 0 { output.append(0x2c) }
                output.append(quote(key))
                output.append(0x3a)
                output.append(try canonical(fields[key]!))
            }
            output.append(0x7d)
            return output
        }
        if let array = object as? [Any] {
            var output = Data([0x5b])
            for (index, value) in array.enumerated() {
                if index > 0 { output.append(0x2c) }
                output.append(try canonical(value))
            }
            output.append(0x5d)
            return output
        }
        if let number = object as? NSNumber,
            String(cString: number.objCType) != "c", number.doubleValue >= 0,
            number.doubleValue <= Double(EffectivePolicyV2Generated.maximumSafeInteger),
            number.doubleValue.rounded() == number.doubleValue
        {
            return Data(String(number.uint64Value).utf8)
        }
        throw EffectivePolicyProtocolError.invalidJSON
    }

    private static func quote(_ text: String) -> Data {
        let hex = Array("0123456789abcdef".utf8)
        var output = Data([0x22])
        for byte in text.utf8 {
            switch byte {
            case 0x22, 0x5c: output.append(contentsOf: [0x5c, byte])
            case 8: output.append(contentsOf: [0x5c, 0x62])
            case 9: output.append(contentsOf: [0x5c, 0x74])
            case 10: output.append(contentsOf: [0x5c, 0x6e])
            case 12: output.append(contentsOf: [0x5c, 0x66])
            case 13: output.append(contentsOf: [0x5c, 0x72])
            case 0..<32:
                output.append(contentsOf: [
                    0x5c, 0x75, 0x30, 0x30, hex[Int(byte >> 4)], hex[Int(byte & 15)],
                ])
            default: output.append(byte)
            }
        }
        output.append(0x22)
        return output
    }

    static func uuid(
        _ text: String, byteCount: Int = EffectivePolicyV2Generated.uuidBytes
    ) throws -> Data {
        guard let value = UUID(uuidString: text),
            Data(value.uuidString.lowercased().utf8) == Data(text.utf8)
        else { throw EffectivePolicyProtocolError.invalidEnvelope }
        var uuid = value.uuid
        let bytes = withUnsafeBytes(of: &uuid) { Data($0) }
        guard bytes.count == byteCount else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
        return bytes
    }

    static func unsigned(_ value: UInt64) throws -> Data {
        var bigEndian = value.bigEndian
        let bytes = withUnsafeBytes(of: &bigEndian) { Data($0) }
        guard bytes.count == EffectivePolicyV2Generated.unsignedIntegerFrameBytes else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
        return bytes
    }

    static func frame(
        _ parts: [Data], lengthBytes: Int = EffectivePolicyV2Generated.frameLengthBytes
    ) throws -> Data {
        var output = Data()
        for part in parts {
            guard lengthBytes > 0, lengthBytes < MemoryLayout<Int>.size,
                part.count < (1 << (lengthBytes * 8))
            else { throw EffectivePolicyProtocolError.invalidEnvelope }
            for byte in (0..<lengthBytes).reversed() {
                output.append(UInt8((part.count >> (byte * 8)) & 255))
            }
            output.append(part)
        }
        return output
    }
}
