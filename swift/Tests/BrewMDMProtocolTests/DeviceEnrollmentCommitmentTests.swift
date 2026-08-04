import Foundation
import XCTest
@testable import BrewMDMProtocol

final class DeviceEnrollmentCommitmentTests:XCTestCase{
    func testRepositoryVectorsAndSignatures()throws{let vector=try readCommitmentVector();for item in vector.cases{let bytes=try DeviceEnrollmentCommitmentProtocolV1.buildSignedBytes(item.envelope);XCTAssertEqual(bytes,try Data(commitmentHex:item.framedHex));XCTAssertEqual(try DeviceEnrollmentCommitmentProtocolV1.parseSignedBytes(bytes),item.envelope);XCTAssertTrue(try DeviceEnrollmentCommitmentProtocolV1.verifySignature(publicKey:vector.publicKey,signature:item.signature,envelope:item.envelope))}}
    func testNullAndPresentEpochHaveDistinctBytes()throws{let vector=try readCommitmentVector();XCTAssertNotEqual(try DeviceEnrollmentCommitmentProtocolV1.buildSignedBytes(vector.cases[0].envelope),try DeviceEnrollmentCommitmentProtocolV1.buildSignedBytes(vector.cases[1].envelope))}
}
private struct CommitmentVector:Decodable{let publicKey:String;let cases:[CommitmentCase]};private struct CommitmentCase:Decodable{let envelope:DeviceEnrollmentCommitmentSignedEnvelopeV1;let framedHex:String;let signature:String}
private func readCommitmentVector()throws->CommitmentVector{let url=URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("vectors/valid/device-enrollment-commitment-v1.json");return try JSONDecoder().decode(CommitmentVector.self,from:Data(contentsOf:url))}
private extension Data{init(commitmentHex:String)throws{self.init();var i=commitmentHex.startIndex;while i<commitmentHex.endIndex{let n=commitmentHex.index(i,offsetBy:2);append(UInt8(commitmentHex[i..<n],radix:16)!);i=n}}}
