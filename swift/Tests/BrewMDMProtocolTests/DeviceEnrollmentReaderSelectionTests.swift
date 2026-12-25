import BrewMDMProtocol
import Foundation
import XCTest

final class DeviceEnrollmentReaderSelectionTests: XCTestCase {
    func testDecodeReaderSelection() throws {
        struct Vector: Decodable {
            struct Refusal: Decodable {
                let from: String
                let to: String
            }
            let raw: String
            let refusals: [Refusal]
        }
        typealias Codec = DeviceEnrollmentCommitmentProtocolV1
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("vectors/valid/device-enrollment-reader-selection-v1.json")
        let vector = try JSONDecoder().decode(Vector.self, from: Data(contentsOf: url))
        let raw = Data(vector.raw.utf8)
        let value = try Codec.decodeReaderSelection(raw)
        XCTAssertEqual(value.schemaId, "urn:brewmdm:protocol:device-enrollment-reader-selection:v1")
        XCTAssertEqual(value.instanceId, "11111111-1111-1111-1111-111111111111")
        XCTAssertEqual(value.claimId, "22222222-2222-2222-2222-222222222222")
        XCTAssertEqual(value.deviceId, "33333333-3333-3333-3333-333333333333")
        XCTAssertEqual(value.keyId, "44444444-4444-4444-4444-444444444444")
        XCTAssertEqual(value.enrolmentId, "55555555-5555-5555-5555-555555555555")
        XCTAssertEqual(value.authenticationGeneration, "66666666-6666-6666-6666-666666666666")
        XCTAssertEqual(value.occurrenceId, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        XCTAssertEqual(value.expiresAt, 1_900_000_000)
        XCTAssertThrowsError(try Codec.decodeChallengeTransport(raw))
        XCTAssertThrowsError(try Codec.decodePairedProposal(raw))
        for refusal in vector.refusals {
            let text = vector.raw.replacingOccurrences(of: refusal.from, with: refusal.to)
            XCTAssertThrowsError(try Codec.decodeReaderSelection(Data(text.utf8)), refusal.to)
        }
        XCTAssertThrowsError(try Codec.decodeReaderSelection(Data("{}".utf8)))
        XCTAssertThrowsError(try Codec.decodeReaderSelection(Data([0xff]) + raw))
        for seconds: UInt64 in [0, 253_402_300_799] {
            let text = vector.raw.replacingOccurrences(of: "1900000000", with: String(seconds))
            XCTAssertEqual(try Codec.decodeReaderSelection(Data(text.utf8)).expiresAt, seconds)
        }
        let padded = raw + Data(repeating: 0x20, count: 8192 - raw.count)
        XCTAssertEqual(try Codec.decodeReaderSelection(padded), value)
        XCTAssertThrowsError(try Codec.decodeReaderSelection(padded + Data([0x20])))
    }
}
