import Foundation
import Testing

@testable import BrewMDMProtocol

@Test("reader capability candidates conform to the shared corpus")
func readerCapabilityCandidatesConformToSharedCorpus() throws {
    let corpus = try readerCapabilityCorpus("valid")
    let candidates = try #require(corpus["readerCapabilityCandidates"] as? [[String: Any]])
    for vector in candidates {
        let candidate = try #require(vector["candidate"] as? [String: Any])
        let expectedCapabilities = try #require(vector["capabilities"] as? [String])
        let expectedDigest = try #require(vector["digest"] as? String)
        let decoded = try ReaderCapabilitiesProtocolV1.decode(
            JSONSerialization.data(withJSONObject: candidate))
        #expect(decoded.readerCapabilities ?? [] == expectedCapabilities)
        #expect(try ReaderCapabilitiesProtocolV1.digest(decoded.readerCapabilities ?? []) == expectedDigest)
    }
}

@Test("reader capability candidates refuse the shared invalid corpus")
func readerCapabilityCandidatesRefuseSharedInvalidCorpus() throws {
    let corpus = try readerCapabilityCorpus("invalid")
    let candidates = try #require(corpus["readerCapabilityCandidates"] as? [[String: Any]])
    for vector in candidates {
        let raw: Data
        if let text = vector["raw"] as? String {
            raw = Data(text.utf8)
        } else {
            raw = try JSONSerialization.data(withJSONObject: try #require(vector["candidate"] as? [String: Any]))
        }
        #expect(throws: (any Error).self) { try ReaderCapabilitiesProtocolV1.decode(raw) }
    }
}

@Test("reader capability encoder omits the incapable state")
func readerCapabilityEncoderOmitsTheIncapableState() throws {
    let deviceId = "00112233-4455-6677-8899-aabbccddeeff"
    let keyId = "11223344-5566-7788-99aa-bbccddeeff00"
    for capabilities: [String]? in [nil, []] {
        let encoded = try ReaderCapabilitiesProtocolV1.encode(
            ReaderCapabilityCandidateV1(
                deviceId: deviceId, keyId: keyId, readerCapabilities: capabilities))
        let object = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        #expect(Set(object.keys) == Set(["deviceId", "keyId"]))
        #expect(try ReaderCapabilitiesProtocolV1.decode(encoded).readerCapabilities == nil)
    }
}

@Test("reader capability limit uses the generated device authentication bound")
func readerCapabilityLimitUsesGeneratedBound() throws {
    let source =
        try JSONSerialization.jsonObject(
            with: Data(
                contentsOf: readerCapabilityRepositoryRoot()
                    .appendingPathComponent("schema/device-authentication-limits.v2.json"))) as! [String: Any]
    #expect(
        (source["maximumReaderCapabilities"] as? NSNumber)?.intValue
            == DeviceAuthenticationV2Limits.maximumReaderCapabilities)
}

private func readerCapabilityCorpus(_ kind: String) throws -> [String: Any] {
    try JSONSerialization.jsonObject(
        with: Data(
            contentsOf: readerCapabilityRepositoryRoot()
                .appendingPathComponent("vectors/\(kind)/device-authentication-v2.json"))) as! [String: Any]
}

private func readerCapabilityRepositoryRoot() -> URL {
    var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    while candidate.path != "/" {
        if FileManager.default.fileExists(
            atPath: candidate.appendingPathComponent("schema/device-authentication-limits.v2.json").path
        ) {
            return candidate
        }
        candidate.deleteLastPathComponent()
    }
    preconditionFailure("repository root not found from \(#filePath)")
}
