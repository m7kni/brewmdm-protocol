import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// One-use pre-authorised enrollment transport and dedicated frame codecs.
///
/// The dedicated request codec carries 16 two-byte-length-framed fields and the response codec
/// carries 19. Both are independent of the 13-frame proof codec in `DeviceAuthenticationProtocolV2`
/// and of its eight-byte integer framing. A refusal is opaque and uniform: every semantic failure
/// surfaces as `DeviceAuthenticationProtocolError.invalidTransport`, and the predecode stage keeps
/// `invalidJSON`, `duplicateKey` and `limitExceeded`.
public enum PreauthorisedEnrollmentProtocolV2 {
    public static let prepareRoute = "/agent/v1/enrollment/preauthorized/prepare"
    public static let reconcileRoute = "/agent/v1/enrollment/preauthorized/reconcile"
    public static let prepareDomain = "brewmdm.pre-authorisation-prepare.v1"
    public static let reconcileDomain = "brewmdm.pre-authorisation-reconciliation-request.v1"
    public static let responseDomain = "brewmdm.pre-authorisation-response.v1"
    public static let requestFrameCount = 16
    public static let responseFrameCount = 19

    /// The epoch range is 1 through the maximum safe integer. It is deliberately *not* the
    /// Unix-seconds range: reusing `maximumUnixSeconds` here would silently narrow the contract.
    public static let minimumEpoch: UInt64 = 1
    public static let maximumEpoch = UInt64(DeviceAuthenticationV2Limits.maximumSafeInteger)

    private static let invalid = DeviceAuthenticationProtocolError.invalidTransport
    private static let requestModes = ["first", "recover", "reconcile"]
    private static let dispositions = ["replayable", "terminal-consumed", "revoked", "terminal-without-binding"]
    private static let prepareOutcomes = ["binding-committed", "terminal-without-binding"]
    private static let claimRoute = "/agent/v1/enrollment/complete"
    private static let claimProofKind = "enrollment-key-possession"

    // MARK: - Transport

    /// Decodes a complete pre-authorised transport message: predecode, then the closed branch rules.
    ///
    /// Predecode enforces the enrollment ingress byte limit before rejecting non-canonical integer
    /// forms and running the shared UTF-8, duplicate-member and object-root checks. Approval
    /// provenance carries no `messageType`, so the shared enrollment dispatch always refuses it and
    /// its branches are closed here instead.
    public static func decodeTransport(_ data: Data) throws -> [String: Any] {
        guard data.count <= DeviceAuthenticationV2Limits.enrollmentIngressBytes else {
            throw DeviceAuthenticationProtocolError.limitExceeded
        }
        try requireCanonicalNumbers(data)
        do {
            return try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(data)
        } catch DeviceAuthenticationProtocolError.invalidTransport {
            guard let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw invalid
            }
            try validateApprovalProvenance(value)
            return value
        }
    }

    /// Closes both approval provenance v1 branches. A capability never supplies an approver, and an
    /// interactive approval never supplies an authorization use.
    public static func validateApprovalProvenance(_ value: [String: Any]) throws {
        guard integer(value["protocolVersion"]) == 1 else { throw invalid }
        switch value["approvalSource"] as? String {
        case "interactive":
            try exactKeys(value, ["protocolVersion", "approvalSource", "approvingOwnerUserId"])
            _ = try uuid(value["approvingOwnerUserId"])
        case "pre-authorised":
            try exactKeys(value, ["protocolVersion", "approvalSource", "authorizationUseId"])
            _ = try uuid(value["authorizationUseId"])
        default:
            throw invalid
        }
    }

    /// Closes every pre-authorised enrollment branch reached from the shared v2 enrollment dispatch.
    static func validateEnrollmentTransport(_ value: [String: Any]) throws {
        guard let type = value["messageType"] as? String, integer(value["protocolVersion"]) == 2 else {
            throw invalid
        }
        switch type {
        case "preauthorized-claim-initiation":
            try validateClaimInitiation(value)
        case "preauthorized-claim-created":
            try validateClaimCreated(value)
        case "preauthorized-claim-refused":
            try exactKeys(value, ["messageType", "protocolVersion", "reason"])
            guard value["reason"] as? String == "authorization-refused" else { throw invalid }
        case "preauthorized-prepare-initiation", "preauthorized-reconciliation-request":
            try validateRequest(value)
        case "preauthorized-prepare-created", "preauthorized-reconciliation-disposition":
            try validateResponse(value)
        default:
            throw invalid
        }
    }

    /// Closes the member set and checks the members that v2 and v3 share.
    private static func validateClaimInitiation(_ value: [String: Any], extraKeys: [String] = []) throws {
        var keys =
            [
                "messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName", "publicKey",
                "preAuthorization",
            ] + extraKeys
        // The presenter pair is optional as a whole: one member without the other is refused.
        if value.keys.contains("serialNumber") || value.keys.contains("hardwareUuid") {
            keys += ["serialNumber", "hardwareUuid"]
            _ = try boundedText(
                value["serialNumber"], DeviceAuthenticationV2Limits.enrollmentPresenterSerialNumberUtf8Bytes)
            _ = try uuid(value["hardwareUuid"])
        }
        try exactKeys(value, keys)
        _ = try variant(value["endpointUpdateVariant"])
        _ = try deviceName(value["proposedDeviceName"])
        _ = try publicKey(value["publicKey"])
        _ = try fixed(value["preAuthorization"], DeviceAuthenticationV2Limits.credentialBytes)
    }

    private static func validateRequest(_ value: [String: Any]) throws {
        var keys = [
            "messageType", "protocolVersion", "serializerVersion", "instanceId", "authorizationId",
            "keyFingerprint", "prepareAttemptNonce", "requestNonce", "endpointUpdateVariant",
            "proposedDeviceName", "publicKey", "trustedResponseSigningEpochs", "signature",
        ]
        let mode = try requestMode(value)
        if mode != "reconcile" { keys.append("prepareMode") }
        if mode == "first" { keys.append("preAuthorization") }
        try exactKeys(value, keys)
        _ = try buildRequestSignedBytes(value)
    }

    private static func validateResponse(_ value: [String: Any]) throws {
        let reconcile = value["messageType"] as? String == "preauthorized-reconciliation-disposition"
        var keys = [
            "messageType", "protocolVersion", "serializerVersion", "instanceId", "authorizationId",
            "keyFingerprint", "prepareAttemptNonce", "requestNonce", "endpointUpdateVariant",
            "proposedDeviceName", "publicKey", "requestMode", "disposition", "signingKeyEpoch",
            "serverSignature",
        ]
        if !reconcile { keys.append("prepareOutcome") }
        if value["continuation"] != nil { keys.append("continuation") }
        if reconcile, value["repair"] != nil { keys.append("repair") }
        try exactKeys(value, keys)
        _ = try buildResponseSignedBytes(value)
    }

    private static func validateClaimCreated(_ value: [String: Any]) throws {
        try exactKeys(
            value,
            [
                "messageType", "protocolVersion", "instanceId", "claimId", "authorizationUseId", "claimSecret",
                "expiresAt", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "method",
                "registeredRoute", "issuedAt", "challengeExpiresAt", "bodyDigest",
            ])
        guard value["messageType"] as? String == "preauthorized-claim-created" else { throw invalid }
        _ = try uuid(value["authorizationUseId"])
        _ = try fixed(value["claimSecret"], DeviceAuthenticationV2Limits.credentialBytes)
        _ = try unixSeconds(value["expiresAt"])
        try validateClaimProof(value)
    }

    private static func validateCompletionChallenge(_ value: [String: Any]) throws {
        try exactKeys(
            value,
            [
                "messageType", "protocolVersion", "instanceId", "claimId", "proofKind", "challenge",
                "challengeId", "deviceId", "keyId", "method", "registeredRoute", "issuedAt",
                "challengeExpiresAt", "bodyDigest",
            ])
        guard value["messageType"] as? String == "claim-consumption-challenge" else { throw invalid }
        try validateClaimProof(value)
    }

    private static func validateClaimProof(_ value: [String: Any]) throws {
        guard integer(value["protocolVersion"]) == 2,
            value["proofKind"] as? String == claimProofKind,
            value["method"] as? String == "POST",
            value["registeredRoute"] as? String == claimRoute
        else { throw invalid }
        for key in ["instanceId", "claimId", "challengeId", "deviceId", "keyId"] {
            _ = try uuid(value[key])
        }
        for key in ["challenge", "bodyDigest"] {
            _ = try fixed(value[key], DeviceAuthenticationV2Limits.challengeBytes)
        }
        for key in ["issuedAt", "challengeExpiresAt"] { _ = try unixSeconds(value[key]) }
    }

    private static func validateContinuation(_ value: Any?) throws -> [String: Any] {
        guard let object = value as? [String: Any], let phase = object["phase"] as? String else {
            throw invalid
        }
        switch phase {
        case "bound-active":
            try exactKeys(object, ["phase"])
        case "reserved-live":
            try exactKeys(object, ["phase", "claimCreated"])
            guard let claim = object["claimCreated"] as? [String: Any] else { throw invalid }
            try validateClaimCreated(claim)
        case "approved-awaiting-completion-challenge", "approved-completion-challenge-live":
            var keys = ["phase", "claimId", "authorizationUseId", "deviceId", "keyId", "claimSecret"]
            if phase == "approved-completion-challenge-live" { keys.append("completionChallenge") }
            try exactKeys(object, keys)
            for key in ["claimId", "authorizationUseId", "deviceId", "keyId"] {
                _ = try uuid(object[key])
            }
            _ = try fixed(object["claimSecret"], DeviceAuthenticationV2Limits.credentialBytes)
            if phase == "approved-completion-challenge-live" {
                guard let challenge = object["completionChallenge"] as? [String: Any] else { throw invalid }
                try validateCompletionChallenge(challenge)
            }
        default:
            throw invalid
        }
        return object
    }

    private static func validateRepair(_ value: Any?) throws -> [String: Any] {
        guard let object = value as? [String: Any] else { throw invalid }
        try exactKeys(object, ["repairLinkId", "successorAuthorizationId"])
        _ = try uuid(object["repairLinkId"])
        _ = try uuid(object["successorAuthorizationId"])
        return object
    }

    // MARK: - Request codec

    public static func buildRequestSignedBytes(_ value: [String: Any]) throws -> Data {
        let mode = try requestMode(value)
        guard integer(value["protocolVersion"]) == 2, integer(value["serializerVersion"]) == 1 else {
            throw invalid
        }
        _ = try signature(value["signature"])
        let reconcile = mode == "reconcile"
        let capability: Data
        if mode == "first" {
            capability = try fixed(value["preAuthorization"], DeviceAuthenticationV2Limits.credentialBytes)
        } else {
            guard value["preAuthorization"] == nil else { throw invalid }
            capability = Data()
        }
        let key = try publicKey(value["publicKey"])
        let fingerprint = try fixed(value["keyFingerprint"], DeviceAuthenticationV2Limits.digestBytes)
        try requireFingerprint(fingerprint, of: key)
        return try frame([
            Data((reconcile ? reconcileDomain : prepareDomain).utf8),
            Data([2]),
            Data([1]),
            Data("POST".utf8),
            Data((reconcile ? reconcileRoute : prepareRoute).utf8),
            Data(mode.utf8),
            try uuid(value["instanceId"]),
            try uuid(value["authorizationId"]),
            fingerprint,
            try fixed(value["prepareAttemptNonce"], DeviceAuthenticationV2Limits.credentialBytes),
            try fixed(value["requestNonce"], DeviceAuthenticationV2Limits.credentialBytes),
            Data(try variant(value["endpointUpdateVariant"]).utf8),
            Data(try deviceName(value["proposedDeviceName"]).utf8),
            key,
            try canonicalEpochBytes(value["trustedResponseSigningEpochs"]),
            capability,
        ])
    }

    /// Strictly decodes the dedicated 16-frame request codec. The returned message re-encodes to the
    /// same bytes; anything that would not is refused.
    public static func parseRequestSignedBytes(_ bytes: Data) throws -> [String: Any] {
        let frames = try parseFrames(bytes, expected: requestFrameCount)
        let reconcile = frames[0] == Data(reconcileDomain.utf8)
        guard reconcile || frames[0] == Data(prepareDomain.utf8),
            frames[1] == Data([2]), frames[2] == Data([1]), frames[3] == Data("POST".utf8),
            frames[4] == Data((reconcile ? reconcileRoute : prepareRoute).utf8),
            let mode = String(data: frames[5], encoding: .utf8),
            reconcile ? mode == "reconcile" : (mode == "first" || mode == "recover")
        else { throw invalid }
        var value: [String: Any] = [
            "messageType": reconcile ? "preauthorized-reconciliation-request" : "preauthorized-prepare-initiation",
            "protocolVersion": 2,
            "serializerVersion": 1,
            "instanceId": try uuidText(frames[6]),
            "authorizationId": try uuidText(frames[7]),
            "keyFingerprint": try base64URL(frames[8], DeviceAuthenticationV2Limits.digestBytes),
            "prepareAttemptNonce": try base64URL(frames[9], DeviceAuthenticationV2Limits.credentialBytes),
            "requestNonce": try base64URL(frames[10], DeviceAuthenticationV2Limits.credentialBytes),
            "endpointUpdateVariant": try variant(String(data: frames[11], encoding: .utf8)),
            "proposedDeviceName": try deviceName(String(data: frames[12], encoding: .utf8)),
            "publicKey": try base64URL(frames[13], DeviceAuthenticationV2Limits.publicKeyBytes),
            "trustedResponseSigningEpochs": try epochs(fromCanonical: frames[14]),
        ]
        if !reconcile { value["prepareMode"] = mode }
        if mode == "first" {
            value["preAuthorization"] = try base64URL(frames[15], DeviceAuthenticationV2Limits.credentialBytes)
        } else if !frames[15].isEmpty {
            throw invalid
        }
        let key = try publicKey(value["publicKey"])
        try requireFingerprint(frames[8], of: key)
        return value
    }

    // MARK: - Response codec

    public static func buildResponseSignedBytes(_ value: [String: Any]) throws -> Data {
        guard let type = value["messageType"] as? String,
            type == "preauthorized-prepare-created" || type == "preauthorized-reconciliation-disposition",
            let mode = value["requestMode"] as? String, requestModes.contains(mode),
            (mode == "reconcile") == (type == "preauthorized-reconciliation-disposition"),
            integer(value["protocolVersion"]) == 2, integer(value["serializerVersion"]) == 1,
            let disposition = value["disposition"] as? String, dispositions.contains(disposition)
        else { throw invalid }
        _ = try signature(value["serverSignature"])
        let reconcile = mode == "reconcile"
        let outcome: String
        if reconcile {
            guard value["prepareOutcome"] == nil else { throw invalid }
            outcome = ""
        } else {
            guard let named = value["prepareOutcome"] as? String, prepareOutcomes.contains(named) else {
                throw invalid
            }
            outcome = named
        }
        var continuation = Data()
        if value["continuation"] != nil {
            guard disposition == "replayable" else { throw invalid }
            continuation = try canonicalJSON(try validateContinuation(value["continuation"]))
        } else if disposition == "replayable" {
            throw invalid
        }
        var repair = Data()
        if value["repair"] != nil {
            guard reconcile, disposition == "terminal-consumed" else { throw invalid }
            repair = try canonicalJSON(try validateRepair(value["repair"]))
        }
        let key = try publicKey(value["publicKey"])
        let fingerprint = try fixed(value["keyFingerprint"], DeviceAuthenticationV2Limits.digestBytes)
        try requireFingerprint(fingerprint, of: key)
        return try frame([
            Data(responseDomain.utf8),
            Data([2]),
            Data([1]),
            Data((reconcile ? reconcileRoute : prepareRoute).utf8),
            Data(mode.utf8),
            try uuid(value["instanceId"]),
            try uuid(value["authorizationId"]),
            fingerprint,
            try fixed(value["prepareAttemptNonce"], DeviceAuthenticationV2Limits.credentialBytes),
            try fixed(value["requestNonce"], DeviceAuthenticationV2Limits.credentialBytes),
            Data(try variant(value["endpointUpdateVariant"]).utf8),
            Data(try deviceName(value["proposedDeviceName"]).utf8),
            key,
            Data(type.utf8),
            Data(outcome.utf8),
            Data(disposition.utf8),
            try epochFrame(value["signingKeyEpoch"]),
            continuation,
            repair,
        ])
    }

    /// Strictly decodes the dedicated 19-frame response codec. The returned message re-encodes to the
    /// same bytes; anything that would not is refused.
    public static func parseResponseSignedBytes(_ bytes: Data) throws -> [String: Any] {
        let frames = try parseFrames(bytes, expected: responseFrameCount)
        guard frames[0] == Data(responseDomain.utf8), frames[1] == Data([2]), frames[2] == Data([1]),
            let mode = String(data: frames[4], encoding: .utf8), requestModes.contains(mode),
            let type = String(data: frames[13], encoding: .utf8),
            let disposition = String(data: frames[15], encoding: .utf8), dispositions.contains(disposition)
        else { throw invalid }
        let reconcile = mode == "reconcile"
        guard frames[3] == Data((reconcile ? reconcileRoute : prepareRoute).utf8),
            type == (reconcile ? "preauthorized-reconciliation-disposition" : "preauthorized-prepare-created")
        else { throw invalid }
        var value: [String: Any] = [
            "messageType": type,
            "protocolVersion": 2,
            "serializerVersion": 1,
            "instanceId": try uuidText(frames[5]),
            "authorizationId": try uuidText(frames[6]),
            "keyFingerprint": try base64URL(frames[7], DeviceAuthenticationV2Limits.digestBytes),
            "prepareAttemptNonce": try base64URL(frames[8], DeviceAuthenticationV2Limits.credentialBytes),
            "requestNonce": try base64URL(frames[9], DeviceAuthenticationV2Limits.credentialBytes),
            "endpointUpdateVariant": try variant(String(data: frames[10], encoding: .utf8)),
            "proposedDeviceName": try deviceName(String(data: frames[11], encoding: .utf8)),
            "publicKey": try base64URL(frames[12], DeviceAuthenticationV2Limits.publicKeyBytes),
            "requestMode": mode,
            "disposition": disposition,
            "signingKeyEpoch": try epoch(fromFrame: frames[16]),
        ]
        if reconcile {
            guard frames[14].isEmpty else { throw invalid }
        } else {
            guard let outcome = String(data: frames[14], encoding: .utf8), prepareOutcomes.contains(outcome)
            else { throw invalid }
            value["prepareOutcome"] = outcome
        }
        if frames[17].isEmpty {
            guard disposition != "replayable" else { throw invalid }
        } else {
            guard disposition == "replayable" else { throw invalid }
            value["continuation"] = try validateContinuation(try canonicalObject(frames[17]))
        }
        if !frames[18].isEmpty {
            guard reconcile, disposition == "terminal-consumed" else { throw invalid }
            value["repair"] = try validateRepair(try canonicalObject(frames[18]))
        }
        let key = try publicKey(value["publicKey"])
        try requireFingerprint(frames[7], of: key)
        return value
    }

    // MARK: - Signature verification

    public static func verifyRequest(_ value: [String: Any]) throws -> Bool {
        try verify(
            publicKeyText: try text(value["publicKey"]), signatureText: try text(value["signature"]),
            signedBytes: try buildRequestSignedBytes(value))
    }

    public static func verifyResponse(publicKey: String, value: [String: Any]) throws -> Bool {
        try verify(
            publicKeyText: publicKey, signatureText: try text(value["serverSignature"]),
            signedBytes: try buildResponseSignedBytes(value))
    }

    /// Verifies a canonical low-S P1363 signature over exactly these bytes. Substituted frames, a
    /// substituted domain, route or mode, and non-canonical epoch bytes all change the signed input.
    public static func verify(publicKeyText: String, signatureText: String, signedBytes: Data) throws -> Bool {
        let key = try P256.Signing.PublicKey(
            x963Representation: DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKeyText))
        let signature = try P256.Signing.ECDSASignature(
            rawRepresentation: DeviceAuthenticationProtocolV2.validateP1363Signature(signatureText))
        return key.isValidSignature(signature, for: signedBytes)
    }

    // MARK: - Epochs

    /// Validates a nonempty, strictly decreasing, duplicate-free epoch array and returns its RFC 8785
    /// bytes. The bound is `maximumSafeInteger`, never `maximumUnixSeconds`.
    public static func canonicalEpochBytes(_ value: Any?) throws -> Data {
        try canonicalJSON(try epochs(value).map { NSNumber(value: $0) })
    }

    private static func epochs(_ value: Any?) throws -> [UInt64] {
        guard let values = value as? [Any], !values.isEmpty else { throw invalid }
        var previous = maximumEpoch + 1
        var result: [UInt64] = []
        for element in values {
            guard let epoch = integer(element), epoch >= minimumEpoch, epoch <= maximumEpoch,
                epoch < previous
            else { throw invalid }
            previous = epoch
            result.append(epoch)
        }
        return result
    }

    private static func epochs(fromCanonical bytes: Data) throws -> [Any] {
        guard let decoded = try? JSONSerialization.jsonObject(with: bytes, options: [.fragmentsAllowed]),
            let array = decoded as? [Any]
        else { throw invalid }
        let validated = try epochs(array)
        guard try canonicalEpochBytes(array) == bytes else { throw invalid }
        return validated.map { NSNumber(value: $0) }
    }

    private static func epochFrame(_ value: Any?) throws -> Data {
        guard let epoch = integer(value), epoch >= minimumEpoch, epoch <= maximumEpoch else {
            throw invalid
        }
        var bytes = Data(repeating: 0, count: DeviceAuthenticationV2Limits.unsignedIntegerFrameBytes)
        var remaining = epoch
        for index in bytes.indices.reversed() {
            bytes[index] = UInt8(remaining & 0xff)
            remaining >>= 8
        }
        return bytes
    }

    private static func epoch(fromFrame bytes: Data) throws -> NSNumber {
        guard bytes.count == DeviceAuthenticationV2Limits.unsignedIntegerFrameBytes else { throw invalid }
        var epoch: UInt64 = 0
        for byte in bytes { epoch = (epoch << 8) | UInt64(byte) }
        guard epoch >= minimumEpoch, epoch <= maximumEpoch else { throw invalid }
        return NSNumber(value: epoch)
    }

    // MARK: - Canonical JSON (RFC 8785, restricted to this cut's value domain)

    private static func canonicalObject(_ bytes: Data) throws -> [String: Any] {
        guard let decoded = try? JSONSerialization.jsonObject(with: bytes),
            let object = decoded as? [String: Any], try canonicalJSON(object) == bytes
        else { throw invalid }
        return object
    }

    private static func canonicalJSON(_ value: Any) throws -> Data {
        var output = Data()
        try appendCanonical(value, to: &output)
        return output
    }

    private static func appendCanonical(_ value: Any, to output: inout Data) throws {
        if let object = value as? [String: Any] {
            // The closed continuation and repair schemas forbid `{}`, so a zero-length frame 17 or 18 is
            // unambiguous.
            guard !object.isEmpty else { throw invalid }
            output.append(0x7B)
            for (index, key) in object.keys.sorted(by: { $0.utf16.lexicographicallyPrecedes($1.utf16) })
                .enumerated()
            {
                if index > 0 { output.append(0x2C) }
                try appendCanonical(key, to: &output)
                output.append(0x3A)
                try appendCanonical(object[key]!, to: &output)
            }
            output.append(0x7D)
            return
        }
        if let array = value as? [Any] {
            output.append(0x5B)
            for (index, element) in array.enumerated() {
                if index > 0 { output.append(0x2C) }
                try appendCanonical(element, to: &output)
            }
            output.append(0x5D)
            return
        }
        if let text = value as? String {
            output.append(0x22)
            for scalar in text.unicodeScalars {
                switch scalar {
                case "\"": output.append(contentsOf: Array("\\\"".utf8))
                case "\\": output.append(contentsOf: Array("\\\\".utf8))
                case "\u{08}": output.append(contentsOf: Array("\\b".utf8))
                case "\u{0C}": output.append(contentsOf: Array("\\f".utf8))
                case "\n": output.append(contentsOf: Array("\\n".utf8))
                case "\r": output.append(contentsOf: Array("\\r".utf8))
                case "\t": output.append(contentsOf: Array("\\t".utf8))
                default:
                    if scalar.value < 0x20 {
                        output.append(contentsOf: Array(String(format: "\\u%04x", scalar.value).utf8))
                    } else {
                        output.append(contentsOf: Array(String(scalar).utf8))
                    }
                }
            }
            output.append(0x22)
            return
        }
        guard let number = integer(value) else { throw invalid }
        output.append(contentsOf: Array(String(number).utf8))
    }

    /// Predecode: the transport root is always an object, and a number is always written in canonical
    /// form. A leading zero or an exponent is a non-canonical spelling of an integer and never reaches
    /// the branch rules; a genuine fraction is well-formed here and is refused by them instead.
    private static func requireCanonicalNumbers(_ data: Data) throws {
        try data.withUnsafeBytes { bytes in
            guard let root = bytes.first(where: { $0 != 0x20 && $0 != 0x09 && $0 != 0x0A && $0 != 0x0D }),
                root == 0x7B
            else { throw DeviceAuthenticationProtocolError.invalidJSON }
            var index = 0
            var inString = false
            while index < bytes.count {
                let byte = bytes[index]
                if inString {
                    if byte == 0x5C {
                        index += 2
                        continue
                    }
                    if byte == 0x22 { inString = false }
                    index += 1
                    continue
                }
                if byte == 0x22 {
                    inString = true
                    index += 1
                    continue
                }
                guard byte == 0x2D || (byte >= 0x30 && byte <= 0x39) else {
                    index += 1
                    continue
                }
                if byte == 0x2D { index += 1 }
                let start = index
                while index < bytes.count, bytes[index] >= 0x30, bytes[index] <= 0x39 { index += 1 }
                guard index > start else { throw DeviceAuthenticationProtocolError.invalidJSON }
                if bytes[start] == 0x30, index - start > 1 {
                    throw DeviceAuthenticationProtocolError.invalidJSON
                }
                if index < bytes.count, bytes[index] == 0x2E {
                    index += 1
                    while index < bytes.count, bytes[index] >= 0x30, bytes[index] <= 0x39 { index += 1 }
                }
                if index < bytes.count, bytes[index] == 0x65 || bytes[index] == 0x45 {
                    throw DeviceAuthenticationProtocolError.invalidJSON
                }
            }
        }
    }

    // MARK: - Frames

    private static func frame(_ frames: [Data]) throws -> Data {
        var output = Data()
        for value in frames {
            guard value.count <= 0xffff else { throw invalid }
            output.append(UInt8(value.count >> 8))
            output.append(UInt8(value.count & 0xff))
            output.append(value)
        }
        return output
    }

    /// A frame is a two-byte unsigned big-endian length followed by exactly that many bytes. A
    /// declared length beyond the remaining input, a trailing byte, a trailing frame and a frame count
    /// other than the expected one are all refused.
    private static func parseFrames(_ bytes: Data, expected: Int) throws -> [Data] {
        var frames: [Data] = []
        var offset = bytes.startIndex
        while offset < bytes.endIndex {
            guard frames.count < expected, bytes.index(offset, offsetBy: 2, limitedBy: bytes.endIndex) != nil
            else { throw invalid }
            let count = Int(bytes[offset]) << 8 | Int(bytes[bytes.index(after: offset)])
            let start = bytes.index(offset, offsetBy: 2)
            guard let end = bytes.index(start, offsetBy: count, limitedBy: bytes.endIndex) else {
                throw invalid
            }
            frames.append(Data(bytes[start..<end]))
            offset = end
        }
        guard frames.count == expected else { throw invalid }
        return frames
    }

    // MARK: - Field helpers

    private static func exactKeys(_ value: [String: Any], _ expected: [String]) throws {
        guard Set(value.keys) == Set(expected) else { throw invalid }
    }

    private static func requestMode(_ value: [String: Any]) throws -> String {
        switch value["messageType"] as? String {
        case "preauthorized-reconciliation-request":
            guard value["prepareMode"] == nil else { throw invalid }
            return "reconcile"
        case "preauthorized-prepare-initiation":
            guard let mode = value["prepareMode"] as? String, mode == "first" || mode == "recover" else {
                throw invalid
            }
            return mode
        default:
            throw invalid
        }
    }

    private static func text(_ value: Any?) throws -> String {
        guard let text = value as? String, !text.isEmpty else { throw invalid }
        return text
    }

    private static func variant(_ value: Any?) throws -> String {
        let variant = try text(value)
        guard variant == "test" || variant == "production" else { throw invalid }
        return variant
    }

    private static func deviceName(_ value: Any?) throws -> String {
        try boundedText(value, DeviceAuthenticationV2Limits.deviceNameUtf8Bytes)
    }

    private static func boundedText(_ value: Any?, _ maximumUtf8Bytes: Int) throws -> String {
        let text = try text(value)
        guard text.utf8.count <= maximumUtf8Bytes,
            text.unicodeScalars.allSatisfy({ !($0.value <= 0x1F || (0x7F...0x9F).contains($0.value)) })
        else { throw invalid }
        return text
    }

    private static func uuid(_ value: Any?) throws -> Data {
        let text = try text(value)
        guard
            fullyMatches(text, "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
            let parsed = UUID(uuidString: text)
        else { throw invalid }
        var raw = parsed.uuid
        return withUnsafeBytes(of: &raw) { Data($0) }
    }

    private static func uuidText(_ bytes: Data) throws -> String {
        guard bytes.count == DeviceAuthenticationV2Limits.uuidBytes else { throw invalid }
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        return "\(hex.prefix(8))-\(hex.dropFirst(8).prefix(4))-\(hex.dropFirst(12).prefix(4))"
            + "-\(hex.dropFirst(16).prefix(4))-\(hex.dropFirst(20))"
    }

    private static func fixed(_ value: Any?, _ count: Int) throws -> Data {
        guard
            let bytes = try? DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
                try text(value), expectedByteCount: count)
        else { throw invalid }
        return bytes
    }

    private static func base64URL(_ bytes: Data, _ count: Int) throws -> String {
        guard bytes.count == count else { throw invalid }
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(bytes)
    }

    private static func publicKey(_ value: Any?) throws -> Data {
        guard let bytes = try? DeviceAuthenticationProtocolV2.validateP256PublicKey(try text(value))
        else { throw invalid }
        return bytes
    }

    private static func signature(_ value: Any?) throws -> Data {
        guard let bytes = try? DeviceAuthenticationProtocolV2.validateP1363Signature(try text(value))
        else { throw invalid }
        return bytes
    }

    /// `keyFingerprint` equals SHA-256 of the decoded 65-byte P-256 point the same message carries.
    private static func requireFingerprint(_ fingerprint: Data, of publicKey: Data) throws {
        guard fingerprint == Data(BrewMDMCryptoSHA256.hash(data: publicKey)) else { throw invalid }
    }

    private static func unixSeconds(_ value: Any?) throws -> UInt64 {
        guard let seconds = integer(value),
            seconds <= UInt64(DeviceAuthenticationV2Limits.maximumUnixSeconds)
        else { throw invalid }
        return seconds
    }

    /// A JSON integer: never a boolean, never a floating-point form, never negative.
    private static func integer(_ value: Any?) -> UInt64? {
        guard let number = value as? NSNumber else { return nil }
        let type = String(cString: number.objCType)
        guard type != "c", type != "d", type != "f", number.doubleValue.isFinite,
            number.doubleValue >= 0, number.doubleValue.rounded(.towardZero) == number.doubleValue,
            number.doubleValue <= Double(UInt64.max)
        else { return nil }
        return number.uint64Value
    }
}

/// The identifiers the server reserves for a claim and returns in `preauthorized-claim-created`.
public struct PreauthorisedClaimCoordinatesV3: Equatable, Sendable {
    public let authorizationUseId: String
    public let claimId: String
    public let challengeId: String
    public let deviceId: String
    public let keyId: String

    public init(
        authorizationUseId: String, claimId: String, challengeId: String, deviceId: String, keyId: String
    ) {
        self.authorizationUseId = authorizationUseId
        self.claimId = claimId
        self.challengeId = challengeId
        self.deviceId = deviceId
        self.keyId = keyId
    }
}

extension PreauthorisedEnrollmentProtocolV2 {
    /// The domain of the proof projection, for a v2 and a v3 claim alike.
    public static let claimProofProjectionDomain = "brewmdm.pre-authorisation-proof-projection.v1"

    /// Validates only initiation v3. Select it from `protocolVersion`, never after v2 refused the bytes.
    /// It neither checks the token nor attests to the declared custody.
    public static func decodeClaimInitiationV3(_ data: Data) throws -> PreauthorisedClaimInitiationV3 {
        do {
            try V4JSON.preflight(
                data, bytes: DeviceAuthenticationV2Limits.enrollmentIngressBytes,
                depth: DeviceAuthenticationV2Limits.nestingDepth,
                nodes: DeviceAuthenticationV2Limits.aggregateJsonNodes, unsigned: ["protocolVersion"])
            guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                value["messageType"] as? String == PreauthorisedClaimInitiationV3.messageType,
                integer(value["protocolVersion"]) == PreauthorisedClaimInitiationV3.protocolVersion
            else { throw invalid }
            try validateClaimInitiation(value, extraKeys: ["platform", "deviceIdentityCustody"])
            let platform = try text(value["platform"])
            let custody = try text(value["deviceIdentityCustody"])
            guard matchesDeviceIdentityCustodyV2(platform, custody) else { throw invalid }
            return PreauthorisedClaimInitiationV3(
                endpointUpdateVariant: try text(value["endpointUpdateVariant"]),
                proposedDeviceName: try text(value["proposedDeviceName"]),
                publicKey: try text(value["publicKey"]),
                preAuthorization: try text(value["preAuthorization"]), platform: platform,
                deviceIdentityCustody: custody, serialNumber: value["serialNumber"] as? String,
                hardwareUuid: value["hardwareUuid"] as? String)
        } catch { throw invalid }
    }

    /// Returns the `bodyDigest` of the created message for a v3 claim. It covers the platform and
    /// custody. A device refuses a created message whose digest differs from this one.
    public static func claimProofDigestV3(
        _ initiation: PreauthorisedClaimInitiationV3, coordinates: PreauthorisedClaimCoordinatesV3
    ) throws -> String {
        var projection: [String: Any] = [
            "authorizationUseId": coordinates.authorizationUseId, "claimId": coordinates.claimId,
            "challengeId": coordinates.challengeId, "deviceId": coordinates.deviceId,
            "keyId": coordinates.keyId,
        ]
        for value in projection.values { _ = try uuid(value) }
        projection["endpointUpdateVariant"] = initiation.endpointUpdateVariant
        projection["proposedDeviceName"] = initiation.proposedDeviceName
        projection["publicKey"] = initiation.publicKey
        projection["platform"] = initiation.platform
        projection["deviceIdentityCustody"] = initiation.deviceIdentityCustody
        if let serialNumber = initiation.serialNumber { projection["serialNumber"] = serialNumber }
        if let hardwareUuid = initiation.hardwareUuid { projection["hardwareUuid"] = hardwareUuid }
        let bytes = Data(claimProofProjectionDomain.utf8) + Data([0]) + (try canonicalJSON(projection))
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            Data(BrewMDMCryptoSHA256.hash(data: bytes)))
    }
}
