import Foundation
import XCTest
@testable import BrewMDMProtocol
extension DeviceInventoryProtocolTests {
  private func v2Vector() throws -> Data { try vector("device-facts-prefix-observations-v2.json") }
  private func v2Object() throws -> [String: Any] { try JSONSerialization.jsonObject(with: v2Vector()) as! [String: Any] }
  private func v2Bytes(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
  func testV2RevisionMatrixAndRequiredNulls() throws {
    let old = try vector("device-facts-extended-v1.json")
    XCTAssertNoThrow(try DeviceFactsProtocolV1.decode(old))
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(old))
    XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(v2Vector()))
    var facts = try DeviceFactsProtocolV2.decode(v2Vector())
    XCTAssertEqual(facts.homebrewPrefixObservations, HomebrewPrefixObservationsV1(optHomebrew: .present, usrLocal: .undetermined))
    XCTAssertEqual(facts.security.daemonPrivacyGrants?.fullDiskAccess, .denied)
    XCTAssertEqual(facts.configurationProfiles?.count, 2)
    let pairs: [HomebrewPrefixObservationsV1?] = [nil, HomebrewPrefixObservationsV1(optHomebrew: .absent, usrLocal: .present), HomebrewPrefixObservationsV1(optHomebrew: .present, usrLocal: .present)]
    for pair in pairs {
      facts.homebrewPrefixObservations = pair
      let encoded = try JSONEncoder().encode(facts)
      XCTAssertEqual(try DeviceFactsProtocolV2.decode(encoded), facts)
      let object = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
      if pair == nil { XCTAssertNil(object["homebrewPrefixObservations"]) }
    }
    facts.hashRevision = "brewmdm.device-facts/v1"
    XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(JSONEncoder().encode(facts)))
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts.hashRevision = "brewmdm.device-facts/v2"
    facts.hardware = DeviceHardwareV1(modelIdentifier: nil, marketingName: nil, architecture: .arm64, chip: nil, physicalMemoryBytes: nil, storageCapacityBytes: nil, storageFreeBytes: nil, serialNumber: nil)
    facts.runtime = DeviceRuntimeV1(uptimeSeconds: nil, lastBootAt: nil, locale: nil, timeZone: nil)
    facts.security = DeviceSecurityV1(systemIntegrityProtectionEnabled: nil, fileVaultEnabled: nil, gatekeeperEnabled: nil, firewallEnabled: nil, secureBoot: nil, xprotectVersion: nil, daemonPrivacyGrants: nil)
    let encoded = try JSONEncoder().encode(facts)
    var object = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
    for (group, except) in [("hardware", "architecture"), ("runtime", ""), ("security", "")] {
      for (key, value) in object[group] as! [String: Any] where key != except { XCTAssertTrue(value is NSNull, "\(group).\(key)") }
    }
    XCTAssertEqual(try DeviceFactsProtocolV2.decode(encoded), facts)
    var hardware = object["hardware"] as! [String: Any]; hardware.removeValue(forKey: "serialNumber"); object["hardware"] = hardware
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
  }
  func testV2ClosedPairAndRawStrictness() throws {
    let pairs: [Any] = [NSNull(), [:] as [String: Any], ["optHomebrew": "present"], ["optHomebrew": NSNull(), "usrLocal": "absent"], ["optHomebrew": "maybe", "usrLocal": "absent"], ["optHomebrew": "present", "usrLocal": "absent", "extra": true], [] as [Any], "present"]
    for pair in pairs {
      var object = try v2Object(); object["homebrewPrefixObservations"] = pair
      XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
    }
    let text = String(decoding: try v2Vector(), as: UTF8.self)
    let replacements = [
      (#""hashRevision":"#, #""hashRevision":"brewmdm.device-facts/v1","hashRevision":"#),
      (#""hashRevision":"#, #""hashRev\u0069sion":"brewmdm.device-facts/v2","hashRevision":"#),
      (#""optHomebrew":"#, #""optHomebrew":"absent","optHomebrew":"#),
      (#""usrLocal":"#, #""usrLoc\u0061l":"absent","usrLocal":"#),
      (#""5301""#, #""\ud800""#)
    ]
    for (from, to) in replacements { XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(Data(text.replacingOccurrences(of: from, with: to).utf8))) }
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(Data([0xef, 0xbb, 0xbf]) + v2Vector()))
    var malformed = try v2Vector()
    let range = try XCTUnwrap(malformed.range(of: Data("5301".utf8)))
    malformed.replaceSubrange(range, with: Data([0xff]))
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(malformed))
  }
  func testV2SharedLimits() throws {
    var facts = try DeviceFactsProtocolV2.decode(v2Vector())
    facts.operatingSystem.version = String(repeating: "x", count: Int(DeviceFactsLimitsV1.osVersionUtf8Bytes))
    XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts.operatingSystem.version += "x"
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts = try DeviceFactsProtocolV2.decode(v2Vector())
    facts.hardware.physicalMemoryBytes = DeviceFactsLimitsV1.maximumByteQuantity
    XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts.hardware.physicalMemoryBytes! += 1
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts = try DeviceFactsProtocolV2.decode(v2Vector())
    facts.configurationProfiles![0].identifier = String(repeating: "x", count: Int(DeviceFactsLimitsV1.profileIdentifierUtf8Bytes))
    XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts.configurationProfiles![0].identifier += "x"
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts = try DeviceFactsProtocolV2.decode(v2Vector())
    facts.configurationProfiles = (0..<Int(DeviceFactsLimitsV1.maximumConfigurationProfiles)).map { ConfigurationProfileV1(identifier: "app.brewmdm.test", uuid: "profile-\($0)", displayName: nil, organization: nil, installedAt: nil, scope: .device) }
    XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    facts.configurationProfiles!.append(ConfigurationProfileV1(identifier: "app.brewmdm.test", uuid: "overflow", displayName: nil, organization: nil, installedAt: nil, scope: .device))
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
    let raw = try v2Vector()
    var atLimit = raw + Data(repeating: 0x20, count: Int(DeviceFactsLimitsV1.outerIngressBytes) - raw.count)
    XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(atLimit))
    atLimit.append(0x20)
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(atLimit))
    var object = try v2Object(); var nested: Any = "present"
    for _ in 0..<Int(DeviceFactsLimitsV1.nestingDepth) { nested = [nested] }
    object["homebrewPrefixObservations"] = ["optHomebrew": nested, "usrLocal": "present"]
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
    object["homebrewPrefixObservations"] = ["optHomebrew": Array(repeating: NSNull(), count: Int(DeviceFactsLimitsV1.aggregateJsonNodes)), "usrLocal": "present"]
    XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
  }
}
final class DeviceInventoryProtocolTests:XCTestCase { func testFutureSkewBoundMatchesAuthoritativeLimits()throws{let url=URL(fileURLWithPath:"../../../schema/device-facts-limits.v1.json",relativeTo:URL(fileURLWithPath:#filePath).deletingLastPathComponent());let source=try XCTUnwrap(try JSONSerialization.jsonObject(with:Data(contentsOf:url)) as? [String:Any]);let want=try XCTUnwrap(source["maximumFutureSkewSeconds"] as? NSNumber);XCTAssertEqual(DeviceFactsLimitsV1.maximumFutureSkewSeconds,want.uint64Value)};private func vector(_ name:String)throws->Data{try Data(contentsOf:URL(fileURLWithPath:"../../../vectors/valid/\(name)",relativeTo:URL(fileURLWithPath:#filePath).deletingLastPathComponent()))};func testFrozenVectors()throws{XCTAssertNoThrow(try DeviceFactsProtocolV1.decode(vector("device-facts-v1.json")));XCTAssertNoThrow(try CustomAttributesProtocolV1.decodeDefinitions(vector("custom-attribute-definitions-v1.json")));XCTAssertNoThrow(try CustomAttributesProtocolV1.decodeValues(vector("custom-attribute-values-v1.json")));XCTAssertNoThrow(try HomebrewDependencyEdgesProtocolV1.decode(vector("homebrew-dependency-edges-v1.json")))};func testDeviceFactsOptionalMembers()throws{let legacy=try DeviceFactsProtocolV1.decode(vector("device-facts-v1.json"));XCTAssertNil(legacy.configurationProfiles);XCTAssertNil(legacy.security.daemonPrivacyGrants);let extended=try DeviceFactsProtocolV1.decode(vector("device-facts-extended-v1.json"));XCTAssertEqual(extended.configurationProfiles?.count,2);XCTAssertEqual(extended.security.daemonPrivacyGrants?.fullDiskAccess, .denied);XCTAssertEqual(extended.security.daemonPrivacyGrants?.appManagement, .undetermined);let reencoded=String(decoding:try JSONEncoder().encode(legacy),as:UTF8.self);XCTAssertFalse(reencoded.contains("configurationProfiles"));XCTAssertFalse(reencoded.contains("daemonPrivacyGrants"));func mutated(_ edit:(inout [String:Any])->Void)throws->Data{var v=try JSONSerialization.jsonObject(with:vector("device-facts-extended-v1.json")) as! [String:Any];edit(&v);return try JSONSerialization.data(withJSONObject:v)};XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(mutated{$0["configurationProfiles"]=NSNull()}));XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(mutated{var s=$0["security"] as! [String:Any];s["daemonPrivacyGrants"]=NSNull();$0["security"]=s}));XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(mutated{var s=$0["security"] as! [String:Any];s["daemonPrivacyGrants"]=["fullDiskAccess":"maybe","appManagement":"granted"];$0["security"]=s}));XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(mutated{var p=$0["configurationProfiles"] as! [[String:Any]];p[1]["scope"]="device";p[1]["uuid"]=p[0]["uuid"];$0["configurationProfiles"]=p}));XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(mutated{var p=$0["configurationProfiles"] as! [[String:Any]];p[0]["installedAt"]="2026-09-07T00:00:00Z";$0["configurationProfiles"]=p}));XCTAssertEqual(try DeviceFactsProtocolV1.decode(mutated{$0["configurationProfiles"]=[]}).configurationProfiles?.count,0)};func testRequiresExplicitCustomAttributeValue()throws{let raw=Data(#"{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-11T12:01:00Z","values":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000001","valueType":"string"}]}"#.utf8);XCTAssertThrowsError(try CustomAttributesProtocolV1.decodeValues(raw))};func testNullableMembersEncodeAsExplicitNull()throws{let extended=try DeviceFactsProtocolV1.decode(vector("device-facts-extended-v1.json"));var facts=extended;facts.hardware=DeviceHardwareV1(modelIdentifier:nil,marketingName:nil,architecture:extended.hardware.architecture,chip:nil,physicalMemoryBytes:nil,storageCapacityBytes:nil,storageFreeBytes:nil,serialNumber:nil);facts.runtime=DeviceRuntimeV1(uptimeSeconds:nil,lastBootAt:nil,locale:nil,timeZone:nil);facts.security=DeviceSecurityV1(systemIntegrityProtectionEnabled:nil,fileVaultEnabled:nil,gatekeeperEnabled:nil,firewallEnabled:nil,secureBoot:nil,xprotectVersion:nil,daemonPrivacyGrants:nil);facts.configurationProfiles=[ConfigurationProfileV1(identifier:"app.brewmdm.enrollment",uuid:"4F4A9A8C-7FBB-4856-8E82-49DF9AB56FEC",displayName:nil,organization:nil,installedAt:nil,scope: .device)];let encoded=try JSONEncoder().encode(facts);let object=try JSONSerialization.jsonObject(with:encoded) as! [String:Any];
// The strict decoder requires every one of these keys to be present, so a
// synthesised encoder that drops the nil members produces a payload the control
// plane rejects. Assert the keys, not just that decoding happened to work.
for key in ["modelIdentifier","marketingName","chip","physicalMemoryBytes","storageCapacityBytes","storageFreeBytes","serialNumber"]{XCTAssertTrue((object["hardware"] as! [String:Any])[key] is NSNull,"hardware.\(key)")};for key in ["uptimeSeconds","lastBootAt","locale","timeZone"]{XCTAssertTrue((object["runtime"] as! [String:Any])[key] is NSNull,"runtime.\(key)")};for key in ["systemIntegrityProtectionEnabled","fileVaultEnabled","gatekeeperEnabled","firewallEnabled","secureBoot","xprotectVersion"]{XCTAssertTrue((object["security"] as! [String:Any])[key] is NSNull,"security.\(key)")};XCTAssertNil((object["security"] as! [String:Any])["daemonPrivacyGrants"]);for key in ["displayName","organization","installedAt"]{XCTAssertTrue(((object["configurationProfiles"] as! [[String:Any]])[0])[key] is NSNull,"configurationProfiles.\(key)")};XCTAssertEqual(try DeviceFactsProtocolV1.decode(encoded),facts);var without=facts;without.configurationProfiles=nil;XCTAssertFalse(String(decoding:try JSONEncoder().encode(without),as:UTF8.self).contains("configurationProfiles"));var empty=facts;empty.configurationProfiles=[];XCTAssertEqual(try DeviceFactsProtocolV1.decode(try JSONEncoder().encode(empty)).configurationProfiles?.count,0)} }
