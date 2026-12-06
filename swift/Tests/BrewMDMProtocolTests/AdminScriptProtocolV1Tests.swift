import BrewMDMProtocol
import Foundation
import XCTest

final class AdminScriptProtocolV1Tests: XCTestCase {
  typealias V = CodecV4Vectors

  func testIndependentSignedAuthority() throws {
    let valid = try V.corpus("admin-script-v1", "valid")
    let raw = try V.encoded(XCTUnwrap(valid["bundle"]))
    let capabilities = Set(try XCTUnwrap(valid["capabilities"] as? [String]))
    let policy = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: capabilities)
    XCTAssertEqual(
      try EffectivePolicyProtocolV4.buildEffectivePolicySignedBytesV4(policy, capabilities: capabilities),
      try V.hex(V.text(valid, "signedBytesHex")))
    XCTAssertTrue(try EffectivePolicyProtocolV4.verifyEffectivePolicyV4(
      policy, publicKey: V.text(valid, "publicKey"), capabilities: capabilities))
    XCTAssertThrowsError(try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
      raw, capabilities: [versionCeilingsEnforcementCapabilityV1]))
    let tampered = try V.replacingBytes(raw, "Synthetic inert", with: "Modified inert")
    XCTAssertThrowsError(try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
      tampered, capabilities: capabilities))
    let candidate = try ReaderCapabilitiesProtocolV2.decode(V.encoded([
      "schemaId": readerCapabilityCandidateSchemaIdV2, "deviceId": policy.deviceId,
      "keyId": policy.instanceId, "readerCapabilities": capabilities.sorted(),
    ]))
    XCTAssertEqual(candidate.readerCapabilities?.first, adminScriptPolicyCapabilityV1)
    let invalid = try V.corpus("admin-script-v1", "invalid")
    for entry in try XCTUnwrap(invalid["policies"] as? [[String: Any]]) {
      let id = try V.text(entry, "id")
      let raw = try V.encoded(XCTUnwrap(entry["bundle"]))
      XCTAssertThrowsError(try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
        raw, capabilities: capabilities), id)
    }
  }

  func testBoundMaskedResultAndInertAttribute() throws {
    let valid = try V.corpus("admin-script-v1", "valid")
    let policy = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
      V.encoded(XCTUnwrap(valid["bundle"])),
      capabilities: Set(XCTUnwrap(valid["capabilities"] as? [String])))
    let result = try XCTUnwrap(valid["result"] as? [String: Any])
    let decoded = try AdminScriptProtocolV1.decodeResult(V.encoded(result))
    XCTAssertEqual(decoded.attribute?.value, "$(literal-data)")
    try AdminScriptProtocolV1.validateResultContext(decoded, policy: policy)
    let invalid = try V.corpus("admin-script-v1", "invalid")
    for entry in try XCTUnwrap(invalid["results"] as? [[String: Any]]) {
      let id = try V.text(entry, "id")
      let overrides = try XCTUnwrap(entry["overrides"] as? [String: Any])
      let raw = try V.encoded(result.merging(overrides) { _, new in new })
      if entry["wireInvalid"] as? Bool == true {
        XCTAssertThrowsError(try AdminScriptProtocolV1.decodeResult(raw), id)
      } else {
        let result = try AdminScriptProtocolV1.decodeResult(raw)
        XCTAssertThrowsError(try AdminScriptProtocolV1.validateResultContext(result, policy: policy), id)
      }
    }
  }

  func testManifestByteLimits() throws {
    let valid = try V.corpus("admin-script-v1", "valid")
    let limits = try V.json("schema/admin-script-limits.v1.json")
    let result = try XCTUnwrap(valid["result"] as? [String: Any])
    let maxOutput = try XCTUnwrap(limits["maximumOutputUtf8Bytes"] as? Int)
    var at = result
    at["stdout"] = String(repeating: "x", count: maxOutput - 2)
    at["stderr"] = "é"
    XCTAssertEqual(try AdminScriptProtocolV1.decodeResult(V.encoded(at)).stderr, "é")
    at["stderr"] = "éx"
    XCTAssertThrowsError(try AdminScriptProtocolV1.decodeResult(V.encoded(at)))
    let policy = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
      V.encoded(XCTUnwrap(valid["bundle"])),
      capabilities: Set(XCTUnwrap(valid["capabilities"] as? [String])))
    var payload = policy.payload
    var scripts = try XCTUnwrap(payload.adminScripts)
    let maxSource = try XCTUnwrap(limits["sourceUtf8Bytes"] as? Int)
    scripts[0].source = String(repeating: "s", count: maxSource - 2) + "é"
    payload.adminScripts = scripts
    XCTAssertNoThrow(try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(payload))
    scripts[0].source += "x"
    payload.adminScripts = scripts
    XCTAssertThrowsError(try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(payload))
    let raw = try V.encoded(result)
    let maxIngress = try XCTUnwrap(limits["resultOuterIngressBytes"] as? Int)
    let padded = raw + Data(repeating: 0x20, count: maxIngress - raw.count)
    XCTAssertNoThrow(try AdminScriptProtocolV1.decodeResult(padded))
    XCTAssertThrowsError(try AdminScriptProtocolV1.decodeResult(padded + Data([0x20])))
  }
}
