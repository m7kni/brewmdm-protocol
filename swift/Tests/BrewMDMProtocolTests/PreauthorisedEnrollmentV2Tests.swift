import Foundation
import Testing

@testable import BrewMDMProtocol

// The shared pre-authorised enrolment corpus is the seam the Go, Swift and TypeScript codecs are
// written against. These tests consume it directly: every accepted case builds and parses with
// byte-identical frames, and every rejected case is refused with the error surface the corpus
// document names for Swift.

@Test("pre-authorised enrolment v2 builds and parses every signed valid case byte for byte")
func preauthorisedEnrolmentV2BuildsEverySignedValidCase() throws {
    let vector = try preauthValidVector()
    let cases = vector["cases"] as! [[String: Any]]
    var requests = 0
    var responses = 0

    for item in cases where (item["signed"] as! String) != "none" {
        let id = item["id"] as! String
        let comment = Comment(rawValue: id)
        let message = item["message"] as! [String: Any]
        let signed = item["signed"] as! String
        let expected = try preauthData(hex: item["signedBytesHex"] as! String)
        let frames = (item["frames"] as! [String]).map { preauthBase64URL($0) }
        let publicKey = item["signingPublicKey"] as! String
        let signature = item["signature"] as! String

        // The signature is authenticated but never framed, so a parsed frame vector carries every
        // member of the message except that one.
        let signatureKey = signed == "request" ? "signature" : "serverSignature"
        let built: Data
        var parsed: [String: Any]
        if signed == "request" {
            requests += 1
            built = try PreauthorisedEnrollmentProtocolV2.buildRequestSignedBytes(message)
            parsed = try PreauthorisedEnrollmentProtocolV2.parseRequestSignedBytes(built)
            #expect(try PreauthorisedEnrollmentProtocolV2.verifyRequest(message), comment)
        } else {
            responses += 1
            built = try PreauthorisedEnrollmentProtocolV2.buildResponseSignedBytes(message)
            parsed = try PreauthorisedEnrollmentProtocolV2.parseResponseSignedBytes(built)
            #expect(
                try PreauthorisedEnrollmentProtocolV2.verifyResponse(publicKey: publicKey, value: message),
                comment)
        }
        parsed[signatureKey] = signature
        #expect(
            try JSONSerialization.data(withJSONObject: parsed, options: [.sortedKeys])
                == JSONSerialization.data(withJSONObject: message, options: [.sortedKeys]), comment)

        #expect(built == expected, comment)
        #expect(
            preauthHex(Data(BrewMDMCryptoSHA256.hash(data: built)))
                == (item["signedBytesSha256Hex"] as! String), comment)
        #expect(try preauthFrames(built, count: frames.count) == frames, comment)
        #expect(
            frames.count
                == (signed == "request"
                    ? PreauthorisedEnrollmentProtocolV2.requestFrameCount
                    : PreauthorisedEnrollmentProtocolV2.responseFrameCount),
            comment)

        // Wire rule 4: a frame vector decodes and re-encodes to the same bytes.
        let rebuilt =
            signed == "request"
            ? try PreauthorisedEnrollmentProtocolV2.buildRequestSignedBytes(parsed)
            : try PreauthorisedEnrollmentProtocolV2.buildResponseSignedBytes(parsed)
        #expect(rebuilt == expected, comment)
        #expect(
            try PreauthorisedEnrollmentProtocolV2.verify(
                publicKeyText: publicKey, signatureText: signature, signedBytes: built), comment)

        _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(
            try JSONSerialization.data(withJSONObject: message))
    }

    #expect(requests == 3)
    #expect(responses == 15)
    #expect(vector["requestFrameCount"] as! Int == PreauthorisedEnrollmentProtocolV2.requestFrameCount)
    #expect(vector["responseFrameCount"] as! Int == PreauthorisedEnrollmentProtocolV2.responseFrameCount)
}

@Test("pre-authorised enrolment v2 accepts every unsigned valid case")
func preauthorisedEnrolmentV2AcceptsEveryUnsignedValidCase() throws {
    let vector = try preauthValidVector()
    var accepted = 0
    for item in (vector["cases"] as! [[String: Any]]) where (item["signed"] as! String) == "none" {
        let message = item["message"] as! [String: Any]
        _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(
            try JSONSerialization.data(withJSONObject: message))
        accepted += 1
    }
    #expect(accepted == 7)
}

@Test("pre-authorised enrolment v2 epochs use the safe-integer range, never the Unix-seconds range")
func preauthorisedEnrolmentV2EpochRangeIsNotUnixSeconds() throws {
    let vector = try preauthValidVector()
    var request = try preauthCase("prepare-initiation-first", in: vector)["message"] as! [String: Any]
    let aboveUnixSeconds = UInt64(DeviceAuthenticationV2Limits.maximumUnixSeconds) + 1

    for accepted in [[PreauthorisedEnrollmentProtocolV2.maximumEpoch, aboveUnixSeconds, 1], [1]] {
        request["trustedResponseSigningEpochs"] = accepted.map { NSNumber(value: $0) }
        #expect(throws: Never.self) {
            try PreauthorisedEnrollmentProtocolV2.buildRequestSignedBytes(request)
        }
    }
    for refused in [[0], [PreauthorisedEnrollmentProtocolV2.maximumEpoch + 1], []] {
        request["trustedResponseSigningEpochs"] = refused.map { NSNumber(value: $0) }
        #expect(throws: DeviceAuthenticationProtocolError.invalidTransport) {
            try PreauthorisedEnrollmentProtocolV2.buildRequestSignedBytes(request)
        }
    }
}

@Test("pre-authorised enrolment v2 accepts only canonical five-group lowercase UUIDs")
func preauthorisedEnrolmentV2RequiresCanonicalUUIDs() throws {
    let vector = try preauthValidVector()
    var request = try preauthCase("prepare-initiation-first", in: vector)["message"] as! [String: Any]
    #expect(throws: Never.self) {
        try PreauthorisedEnrollmentProtocolV2.buildRequestSignedBytes(request)
    }
    // A four-group pattern matches no canonical UUID, so it would refuse every live message.
    for candidate in [
        "00112233-4455-6677-8899-aabbccddeeff", "ffffffff-ffff-ffff-ffff-ffffffffffff",
    ] {
        request["instanceId"] = candidate
        #expect(throws: Never.self) {
            try PreauthorisedEnrollmentProtocolV2.buildRequestSignedBytes(request)
        }
    }
}

@Test("pre-authorised enrolment v2 rejection classes are a closed vocabulary")
func preauthorisedEnrolmentV2RejectionClassesAreClosed() throws {
    let invalid = try preauthInvalidVector()
    let declared = Set(invalid["rejectionClasses"] as! [String])
    let used = Set((invalid["cases"] as! [[String: Any]]).map { $0["class"] as! String })
    #expect(used == declared)
    #expect(declared.count == 25)
    #expect((invalid["cases"] as! [[String: Any]]).count == 530)
}

@Test("Swift refuses every shared pre-authorised enrolment v2 invalid case")
func preauthorisedEnrolmentV2RefusesEveryInvalidCase() throws {
    let valid = try preauthValidVector()
    let invalid = try preauthInvalidVector()
    let predecodeErrors: Set<DeviceAuthenticationProtocolError> = [
        .invalidJSON, .duplicateKey, .limitExceeded,
    ]
    // A structural codec class changes the frame vector itself, so the strict parser refuses it as
    // well as the signature. A frame substitution stays well formed and only breaks the signature.
    let structural: Set<String> = [
        "wrong-domain", "wrong-route-mode", "wrong-frame-width", "noncanonical-epoch-bytes",
    ]
    var refused: [String: Int] = [:]

    for item in invalid["cases"] as! [[String: Any]] {
        let id = item["id"] as! String
        let comment = Comment(rawValue: id)
        let klass = item["class"] as! String
        let layer = item["layer"] as! String
        // A negative or fractional number is refused by the shared predecode before any branch rule
        // reads it, whichever entry point the caller used.
        let refusedByPredecode = layer == "predecode" || id.hasSuffix("-negative") || id.hasSuffix("-fractional")
        var rejected = false

        switch item["operation"] as! String {
        case "reject-message":
            let base = try preauthCase(item["base"] as! String, in: valid)
            let patched = try preauthApply(
                patch: item["patch"] as! [[String: Any]], to: base["message"] as! [String: Any])
            let data = try JSONSerialization.data(withJSONObject: patched)
            rejected = preauthRefuses(comment) {
                _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(data)
            } expecting: {
                refusedByPredecode ? predecodeErrors.contains($0) : $0 == .invalidTransport
            }

        case "reject-raw":
            let data = try preauthData(hex: item["rawHex"] as! String)
            rejected = preauthRefuses(comment) {
                _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(data)
            } expecting: {
                refusedByPredecode ? predecodeErrors.contains($0) : $0 == .invalidTransport
            }

        case "reject-frames":
            let bytes = try preauthData(hex: item["signedBytesHex"] as! String)
            let request = preauthRefuses(comment) {
                _ = try PreauthorisedEnrollmentProtocolV2.parseRequestSignedBytes(bytes)
            } expecting: {
                $0 == .invalidTransport
            }
            let response = preauthRefuses(comment) {
                _ = try PreauthorisedEnrollmentProtocolV2.parseResponseSignedBytes(bytes)
            } expecting: {
                $0 == .invalidTransport
            }
            rejected = request && response

        case "reject-signed-bytes":
            let base = try preauthCase(item["base"] as! String, in: valid)
            let bytes = try preauthData(hex: item["signedBytesHex"] as! String)
            rejected = preauthUnverified(comment) {
                try PreauthorisedEnrollmentProtocolV2.verify(
                    publicKeyText: base["signingPublicKey"] as! String,
                    signatureText: base["signature"] as! String, signedBytes: bytes)
            }
            if structural.contains(klass) {
                let parsed = preauthRefuses(comment) {
                    if (base["signed"] as! String) == "request" {
                        _ = try PreauthorisedEnrollmentProtocolV2.parseRequestSignedBytes(bytes)
                    } else {
                        _ = try PreauthorisedEnrollmentProtocolV2.parseResponseSignedBytes(bytes)
                    }
                } expecting: {
                    $0 == .invalidTransport
                }
                rejected = rejected && parsed
            }

        case "reject-signature":
            let base = try preauthCase(item["base"] as! String, in: valid)
            let bytes = try preauthData(hex: base["signedBytesHex"] as! String)
            rejected = preauthUnverified(comment) {
                try PreauthorisedEnrollmentProtocolV2.verify(
                    publicKeyText: base["signingPublicKey"] as! String,
                    signatureText: item["signature"] as! String, signedBytes: bytes)
            }

        case "reject-public-key":
            rejected = preauthRefuses(comment) {
                _ = try DeviceAuthenticationProtocolV2.validateP256PublicKey(item["publicKey"] as! String)
            } expecting: { _ in
                true
            }

        default:
            Issue.record("unknown pre-authorised invalid operation for \(id)")
        }

        if rejected { refused[klass, default: 0] += 1 }
    }

    #expect(refused.values.reduce(0, +) == (invalid["cases"] as! [[String: Any]]).count)
    #expect(
        refused == [
            "duplicate-epochs": 4, "duplicate-member": 17, "epoch-out-of-range": 22, "extra-member": 18,
            "fingerprint-mismatch": 4, "frame-substitution": 38, "high-s-signature": 4, "invalid-point": 5,
            "invalid-signature": 6, "missing-member": 152, "name-over-limit": 8, "noncanonical-encoding": 15,
            "noncanonical-epoch-bytes": 5, "noncanonical-json": 7, "null-member": 153, "serial-number-over-limit": 4,
            "unsorted-epochs": 4,
            "unvalidated-continuation": 11, "unvalidated-repair": 6, "wrong-branch": 16, "wrong-domain": 4,
            "wrong-frame-count": 5, "wrong-frame-width": 10, "wrong-length": 4, "wrong-route-mode": 8,
        ])
}

@Test("pre-authorised enrolment v2 enforces ingress byte limit before canonical number scan")
func preauthorisedEnrolmentV2EnforcesIngressByteLimitBeforeCanonicalScan() throws {
    let limit = DeviceAuthenticationV2Limits.enrollmentIngressBytes

    func paddedPayload(prefix: String, suffix: String, totalBytes: Int) -> Data {
        let padCount = totalBytes - prefix.utf8.count - suffix.utf8.count
        precondition(padCount >= 0)
        return Data((prefix + String(repeating: "a", count: padCount) + suffix).utf8)
    }

    let oversizedLeadingZero = paddedPayload(prefix: "{\"n\":01,\"p\":\"", suffix: "\"}", totalBytes: limit + 1)
    let oversizedExponent = paddedPayload(prefix: "{\"n\":1e2,\"p\":\"", suffix: "\"}", totalBytes: limit + 1)
    let oversizedNonObject = paddedPayload(prefix: "[\"", suffix: "\"]", totalBytes: limit + 1)
    let oversizedObject = paddedPayload(prefix: "{\"p\":\"", suffix: "\"}", totalBytes: limit + 1)

    for payload in [oversizedLeadingZero, oversizedExponent, oversizedNonObject, oversizedObject] {
        #expect(payload.count == limit + 1)
        #expect(throws: DeviceAuthenticationProtocolError.limitExceeded) {
            _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(payload)
        }
    }

    let atLimitLeadingZero = paddedPayload(prefix: "{\"n\":01,\"p\":\"", suffix: "\"}", totalBytes: limit)
    let atLimitNonObject = paddedPayload(prefix: "[\"", suffix: "\"]", totalBytes: limit)
    for payload in [atLimitLeadingZero, atLimitNonObject] {
        #expect(payload.count == limit)
        #expect(throws: DeviceAuthenticationProtocolError.invalidJSON) {
            _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(payload)
        }
    }

    let vector = try preauthValidVector()
    let message = try preauthCase("prepare-initiation-first", in: vector)["message"] as! [String: Any]
    let encoded = try JSONSerialization.data(withJSONObject: message)
    let paddedValid = Data(repeating: 0x20, count: limit - encoded.count) + encoded
    #expect(paddedValid.count == limit)
    #expect(throws: Never.self) {
        _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(paddedValid)
    }

    // Non-zero startIndex Data slice should scan identically without copying.
    let slicedValid = (Data([0xFF, 0xFE]) + encoded).dropFirst(2)
    #expect(slicedValid.startIndex != 0)
    #expect(throws: Never.self) {
        _ = try PreauthorisedEnrollmentProtocolV2.decodeTransport(slicedValid)
    }
}

// MARK: - Corpus helpers

private func preauthRepositoryRoot() -> URL {
    URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent()
}

private func preauthValidVector() throws -> [String: Any] {
    try JSONSerialization.jsonObject(
        with: Data(
            contentsOf: preauthRepositoryRoot().appendingPathComponent(
                "vectors/valid/preauthorised-enrolment-v2.json"))) as! [String: Any]
}

private func preauthInvalidVector() throws -> [String: Any] {
    try JSONSerialization.jsonObject(
        with: Data(
            contentsOf: preauthRepositoryRoot().appendingPathComponent(
                "vectors/invalid/preauthorised-enrolment-v2.json"))) as! [String: Any]
}

private func preauthCase(_ id: String, in vector: [String: Any]) throws -> [String: Any] {
    guard let item = (vector["cases"] as! [[String: Any]]).first(where: { $0["id"] as! String == id })
    else { throw DeviceAuthenticationProtocolError.invalidTransport }
    return item
}

private func preauthData(hex: String) throws -> Data {
    guard hex.count.isMultiple(of: 2) else { throw DeviceAuthenticationProtocolError.invalidTransport }
    var result = Data()
    var index = hex.startIndex
    while index < hex.endIndex {
        let end = hex.index(index, offsetBy: 2)
        guard let byte = UInt8(hex[index..<end], radix: 16) else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        result.append(byte)
        index = end
    }
    return result
}

private func preauthHex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func preauthBase64URL(_ value: String) -> Data {
    guard !value.isEmpty else { return Data() }
    var translated = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    translated += String(repeating: "=", count: (4 - translated.count % 4) % 4)
    return Data(base64Encoded: translated) ?? Data()
}

private func preauthFrames(_ bytes: Data, count: Int) throws -> [Data] {
    var frames: [Data] = []
    var offset = bytes.startIndex
    while offset < bytes.endIndex, frames.count < count {
        let length = Int(bytes[offset]) << 8 | Int(bytes[bytes.index(after: offset)])
        let start = bytes.index(offset, offsetBy: 2)
        let end = bytes.index(start, offsetBy: length)
        frames.append(Data(bytes[start..<end]))
        offset = end
    }
    return frames
}

private func preauthApply(patch: [[String: Any]], to message: [String: Any]) throws -> [String: Any] {
    var result = message
    for step in patch {
        let path = step["path"] as! [String]
        if step["remove"] as? Bool == true {
            result = try preauthSet(nil, at: path, in: result)
        } else {
            result = try preauthSet(step["value"] ?? NSNull(), at: path, in: result)
        }
    }
    return result
}

private func preauthSet(_ value: Any?, at path: [String], in object: [String: Any]) throws
    -> [String: Any]
{
    var result = object
    guard let key = path.first else { throw DeviceAuthenticationProtocolError.invalidTransport }
    if path.count == 1 {
        if let value { result[key] = value } else { result.removeValue(forKey: key) }
        return result
    }
    guard let nested = result[key] as? [String: Any] else {
        throw DeviceAuthenticationProtocolError.invalidTransport
    }
    result[key] = try preauthSet(value, at: Array(path.dropFirst()), in: nested)
    return result
}

private func preauthRefuses(
    _ comment: Comment, _ operation: () throws -> Void,
    expecting accepts: (DeviceAuthenticationProtocolError) -> Bool
) -> Bool {
    do {
        try operation()
        Issue.record("invalid pre-authorised case was accepted: \(comment.rawValue)")
        return false
    } catch let error as DeviceAuthenticationProtocolError {
        #expect(accepts(error), comment)
        return accepts(error)
    } catch {
        #expect(Bool(false), comment)
        return false
    }
}

private func preauthUnverified(_ comment: Comment, _ operation: () throws -> Bool) -> Bool {
    do {
        let verified = try operation()
        #expect(!verified, comment)
        return !verified
    } catch is DeviceAuthenticationProtocolError {
        return true
    } catch {
        #expect(Bool(false), comment)
        return false
    }
}
