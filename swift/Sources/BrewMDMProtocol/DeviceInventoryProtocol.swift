import Foundation

public enum DeviceInventoryProtocolError: Error, Equatable, Sendable { case invalidRecord }
private func inventoryExact(_ value: Any?, _ keys: Set<String>) -> [String: Any]? { guard let object=value as? [String:Any], Set(object.keys)==keys else{return nil};return object }
private func inventoryExactOptional(_ value: Any?, _ required: Set<String>, _ optional: Set<String>) -> [String: Any]? { guard let object=value as? [String:Any], required.isSubset(of: Set(object.keys)), Set(object.keys).isSubset(of: required.union(optional)), optional.allSatisfy({ object[$0] == nil || !($0 == "" || object[$0] is NSNull) }) else{return nil};return object }
private func inventoryExactArray(_ value:Any?,_ keys:Set<String>)->[[String:Any]]?{guard let values=value as? [[String:Any]],values.allSatisfy({Set($0.keys)==keys})else{return nil};return values}
private func inventoryDependencyPackages(_ value:Any?)->Bool{guard let packages=inventoryExactArray(value,Set(["identity","declaredDependencies","installedDependencies"]))else{return false};return packages.allSatisfy({inventoryExact($0["identity"],Set(["tap","token"])) != nil && inventoryExactArray($0["declaredDependencies"],Set(["tap","token"])) != nil && inventoryExactArray($0["installedDependencies"],Set(["tap","token"])) != nil})}
private func inventoryDate(_ value:String)->Date? { ISO8601DateFormatter().date(from:value) }
private func inventoryText(_ value:String?, _ maximum:UInt64)->Bool { value == nil || (!(value?.isEmpty ?? true) && UInt64(value!.utf8.count) <= maximum) }
private func inventoryPreflight(_ data:Data,_ bytes:UInt64,_ depth:UInt64,_ nodes:UInt64)throws->[String:Any]{do{try StrictJSONPreflight.validate(data,maximumBytes:Int(bytes),maximumNestingDepth:Int(depth),maximumNodes:Int(nodes));guard let root=try JSONSerialization.jsonObject(with:data) as? [String:Any] else{throw DeviceInventoryProtocolError.invalidRecord};return root}catch{throw DeviceInventoryProtocolError.invalidRecord}}

public enum DeviceFactsProtocolV1 {
  public static func decode(_ data:Data)throws->DeviceFactsV1 { let root=try inventoryPreflight(data,DeviceFactsLimitsV1.outerIngressBytes,DeviceFactsLimitsV1.nestingDepth,DeviceFactsLimitsV1.aggregateJsonNodes); guard inventoryExactOptional(root,Set(["hashRevision","collectedAt","operatingSystem","hardware","runtime","security"]),Set(["configurationProfiles"])) != nil, inventoryExact(root["operatingSystem"],Set(["name","version","build"])) != nil, inventoryExact(root["hardware"],Set(["modelIdentifier","marketingName","architecture","chip","physicalMemoryBytes","storageCapacityBytes","storageFreeBytes","serialNumber"])) != nil, inventoryExact(root["runtime"],Set(["uptimeSeconds","lastBootAt","locale","timeZone"])) != nil, let security=inventoryExactOptional(root["security"],Set(["systemIntegrityProtectionEnabled","fileVaultEnabled","gatekeeperEnabled","firewallEnabled","secureBoot","xprotectVersion"]),Set(["daemonPrivacyGrants"])), security["daemonPrivacyGrants"] == nil || inventoryExact(security["daemonPrivacyGrants"],Set(["fullDiskAccess","appManagement"])) != nil, root["configurationProfiles"] == nil || inventoryExactArray(root["configurationProfiles"],Set(["identifier","uuid","displayName","organization","installedAt","scope"])) != nil else { throw DeviceInventoryProtocolError.invalidRecord }; do { let v=try JSONDecoder().decode(DeviceFactsV1.self,from:data); guard valid(v) else{throw DeviceInventoryProtocolError.invalidRecord};return v } catch { throw DeviceInventoryProtocolError.invalidRecord } }
  private static func valid(_ v:DeviceFactsV1)->Bool { guard v.hashRevision=="brewmdm.device-facts/v1",let collected=inventoryDate(v.collectedAt),v.operatingSystem.name=="macOS",inventoryText(v.operatingSystem.version,DeviceFactsLimitsV1.osVersionUtf8Bytes),inventoryText(v.operatingSystem.build,DeviceFactsLimitsV1.osBuildUtf8Bytes),inventoryText(v.hardware.modelIdentifier,DeviceFactsLimitsV1.modelIdentifierUtf8Bytes),inventoryText(v.hardware.marketingName,DeviceFactsLimitsV1.marketingNameUtf8Bytes),inventoryText(v.hardware.chip,DeviceFactsLimitsV1.chipUtf8Bytes),inventoryText(v.hardware.serialNumber,DeviceFactsLimitsV1.serialNumberUtf8Bytes),inventoryText(v.runtime.locale,DeviceFactsLimitsV1.localeUtf8Bytes),inventoryText(v.runtime.timeZone,DeviceFactsLimitsV1.timeZoneUtf8Bytes),inventoryText(v.security.xprotectVersion,DeviceFactsLimitsV1.xprotectVersionUtf8Bytes) else{return false}; for n in [v.hardware.physicalMemoryBytes,v.hardware.storageCapacityBytes,v.hardware.storageFreeBytes]{if let n,n>DeviceFactsLimitsV1.maximumByteQuantity{return false}};if let n=v.runtime.uptimeSeconds,n>DeviceFactsLimitsV1.maximumUptimeSeconds{return false};if let free=v.hardware.storageFreeBytes,let cap=v.hardware.storageCapacityBytes,free>cap{return false};if let boot=v.runtime.lastBootAt { guard let date=inventoryDate(boot),date<=collected else{return false} };if let profiles=v.configurationProfiles { guard UInt64(profiles.count)<=DeviceFactsLimitsV1.maximumConfigurationProfiles else{return false};var seen=Set<String>();for p in profiles { guard inventoryText(p.identifier,DeviceFactsLimitsV1.profileIdentifierUtf8Bytes),inventoryText(p.uuid,DeviceFactsLimitsV1.profileUuidUtf8Bytes),inventoryText(p.displayName,DeviceFactsLimitsV1.profileDisplayNameUtf8Bytes),inventoryText(p.organization,DeviceFactsLimitsV1.profileOrganizationUtf8Bytes),seen.insert(p.scope.rawValue+"\u{0}"+p.uuid).inserted else{return false};if let at=p.installedAt { guard let date=inventoryDate(at),date<=collected else{return false} } } };return true }
}
public enum DeviceFactsProtocolV2 {
  public static func decode(_ data: Data) throws -> DeviceFactsV2 {
    let root = try inventoryPreflight(data, DeviceFactsLimitsV1.outerIngressBytes, DeviceFactsLimitsV1.nestingDepth, DeviceFactsLimitsV1.aggregateJsonNodes)
    guard inventoryExactOptional(root, Set(["hashRevision", "collectedAt", "operatingSystem", "hardware", "runtime", "security"]), Set(["configurationProfiles", "homebrewPrefixObservations"])) != nil,
      inventoryExact(root["operatingSystem"], Set(["name", "version", "build"])) != nil,
      inventoryExact(root["hardware"], Set(["modelIdentifier", "marketingName", "architecture", "chip", "physicalMemoryBytes", "storageCapacityBytes", "storageFreeBytes", "serialNumber"])) != nil,
      inventoryExact(root["runtime"], Set(["uptimeSeconds", "lastBootAt", "locale", "timeZone"])) != nil,
      let security = inventoryExactOptional(root["security"], Set(["systemIntegrityProtectionEnabled", "fileVaultEnabled", "gatekeeperEnabled", "firewallEnabled", "secureBoot", "xprotectVersion"]), Set(["daemonPrivacyGrants"])),
      security["daemonPrivacyGrants"] == nil || inventoryExact(security["daemonPrivacyGrants"], Set(["fullDiskAccess", "appManagement"])) != nil,
      root["configurationProfiles"] == nil || inventoryExactArray(root["configurationProfiles"], Set(["identifier", "uuid", "displayName", "organization", "installedAt", "scope"])) != nil,
      root["homebrewPrefixObservations"] == nil || inventoryExact(root["homebrewPrefixObservations"], Set(["optHomebrew", "usrLocal"])) != nil
    else { throw DeviceInventoryProtocolError.invalidRecord }
    do {
      let v = try JSONDecoder().decode(DeviceFactsV2.self, from: data)
      guard valid(v) else { throw DeviceInventoryProtocolError.invalidRecord }
      return v
    } catch { throw DeviceInventoryProtocolError.invalidRecord }
  }
  private static func valid(_ v: DeviceFactsV2) -> Bool {
    guard v.hashRevision == "brewmdm.device-facts/v2", let collected = inventoryDate(v.collectedAt), v.operatingSystem.name == "macOS",
      inventoryText(v.operatingSystem.version, DeviceFactsLimitsV1.osVersionUtf8Bytes), inventoryText(v.operatingSystem.build, DeviceFactsLimitsV1.osBuildUtf8Bytes),
      inventoryText(v.hardware.modelIdentifier, DeviceFactsLimitsV1.modelIdentifierUtf8Bytes), inventoryText(v.hardware.marketingName, DeviceFactsLimitsV1.marketingNameUtf8Bytes),
      inventoryText(v.hardware.chip, DeviceFactsLimitsV1.chipUtf8Bytes), inventoryText(v.hardware.serialNumber, DeviceFactsLimitsV1.serialNumberUtf8Bytes),
      inventoryText(v.runtime.locale, DeviceFactsLimitsV1.localeUtf8Bytes), inventoryText(v.runtime.timeZone, DeviceFactsLimitsV1.timeZoneUtf8Bytes),
      inventoryText(v.security.xprotectVersion, DeviceFactsLimitsV1.xprotectVersionUtf8Bytes) else { return false }
    for n in [v.hardware.physicalMemoryBytes, v.hardware.storageCapacityBytes, v.hardware.storageFreeBytes] { if let n, n > DeviceFactsLimitsV1.maximumByteQuantity { return false } }
    if let n = v.runtime.uptimeSeconds, n > DeviceFactsLimitsV1.maximumUptimeSeconds { return false }
    if let free = v.hardware.storageFreeBytes, let cap = v.hardware.storageCapacityBytes, free > cap { return false }
    if let boot = v.runtime.lastBootAt { guard let date = inventoryDate(boot), date <= collected else { return false } }
    if let profiles = v.configurationProfiles {
      guard UInt64(profiles.count) <= DeviceFactsLimitsV1.maximumConfigurationProfiles else { return false }
      var seen = Set<String>()
      for p in profiles {
        guard inventoryText(p.identifier, DeviceFactsLimitsV1.profileIdentifierUtf8Bytes), inventoryText(p.uuid, DeviceFactsLimitsV1.profileUuidUtf8Bytes), inventoryText(p.displayName, DeviceFactsLimitsV1.profileDisplayNameUtf8Bytes), inventoryText(p.organization, DeviceFactsLimitsV1.profileOrganizationUtf8Bytes), seen.insert(p.scope.rawValue + "\u{0}" + p.uuid).inserted else { return false }
        if let at = p.installedAt { guard let date = inventoryDate(at), date <= collected else { return false } }
      }
    }
    return true
  }
}
/// The platform-keyed device facts union. A member of one platform cannot be expressed on the other.
public enum DeviceFactsV3: Codable, Equatable, Sendable {
  case macos(MacOSDeviceFactsV3)
  case linux(LinuxDeviceFactsV3)
  private enum CodingKeys: String, CodingKey { case platform }
  public var platform: DeviceFactsPlatformV3 {
    switch self {
    case .macos: return .macos
    case .linux: return .linux
    }
  }
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    switch try container.decode(DeviceFactsPlatformV3.self, forKey: .platform) {
    case .macos: self = .macos(try MacOSDeviceFactsV3(from: decoder))
    case .linux: self = .linux(try LinuxDeviceFactsV3(from: decoder))
    }
  }
  public func encode(to encoder: any Encoder) throws {
    switch self {
    case .macos(let facts): try facts.encode(to: encoder)
    case .linux(let facts): try facts.encode(to: encoder)
    }
  }
}
public enum DeviceFactsProtocolV3 {
  private static let requiredMembers = Set(["hashRevision", "platform", "collectedAt", "operatingSystem", "hardware", "runtime", "security"])
  /// Reads the platform first and decodes only that branch. There is no default branch.
  public static func decode(_ data: Data) throws -> DeviceFactsV3 {
    let root = try inventoryPreflight(data, DeviceFactsLimitsV1.outerIngressBytes, DeviceFactsLimitsV1.nestingDepth, DeviceFactsLimitsV1.aggregateJsonNodes)
    guard let name = root["platform"] as? String, let platform = DeviceFactsPlatformV3(rawValue: name),
      inventoryExact(root["hardware"], Set(["modelIdentifier", "marketingName", "architecture", "chip", "physicalMemoryBytes", "storageCapacityBytes", "storageFreeBytes", "serialNumber"])) != nil,
      inventoryExact(root["runtime"], Set(["uptimeSeconds", "lastBootAt", "locale", "timeZone"])) != nil
    else { throw DeviceInventoryProtocolError.invalidRecord }
    do {
      switch platform {
      case .macos:
        guard macOSShape(root) else { throw DeviceInventoryProtocolError.invalidRecord }
        let facts = try JSONDecoder().decode(MacOSDeviceFactsV3.self, from: data)
        guard valid(facts) else { throw DeviceInventoryProtocolError.invalidRecord }
        return .macos(facts)
      case .linux:
        guard linuxShape(root) else { throw DeviceInventoryProtocolError.invalidRecord }
        let facts = try JSONDecoder().decode(LinuxDeviceFactsV3.self, from: data)
        guard valid(facts) else { throw DeviceInventoryProtocolError.invalidRecord }
        return .linux(facts)
      }
    } catch { throw DeviceInventoryProtocolError.invalidRecord }
  }
  private static func macOSShape(_ root: [String: Any]) -> Bool {
    guard inventoryExactOptional(root, requiredMembers, Set(["configurationProfiles", "homebrewPrefixObservations"])) != nil,
      inventoryExact(root["operatingSystem"], Set(["name", "version", "build"])) != nil,
      let security = inventoryExactOptional(root["security"], Set(["systemIntegrityProtectionEnabled", "fileVaultEnabled", "gatekeeperEnabled", "firewallEnabled", "secureBoot", "xprotectVersion"]), Set(["daemonPrivacyGrants"]))
    else { return false }
    if let grants = security["daemonPrivacyGrants"] {
      guard inventoryExact(grants, Set(["fullDiskAccess", "appManagement"])) != nil else { return false }
    }
    if let profiles = root["configurationProfiles"] {
      guard inventoryExactArray(profiles, Set(["identifier", "uuid", "displayName", "organization", "installedAt", "scope"])) != nil else { return false }
    }
    if let observations = root["homebrewPrefixObservations"] {
      guard inventoryExact(observations, Set(["optHomebrew", "usrLocal"])) != nil else { return false }
    }
    return true
  }
  private static func linuxShape(_ root: [String: Any]) -> Bool {
    inventoryExact(root, requiredMembers) != nil
      && inventoryExact(root["operatingSystem"], Set(["name", "distributionId", "version", "kernelRelease"])) != nil
      && inventoryExact(root["security"], Set(["uefiSecureBoot", "kernelLockdown", "selinux", "appArmor", "rootVolumeEncryption"])) != nil
  }
  private static func valid(_ v: MacOSDeviceFactsV3) -> Bool {
    guard v.hashRevision == "brewmdm.device-facts/v3", v.platform == .macos, let collected = inventoryDate(v.collectedAt),
      v.operatingSystem.name == "macOS",
      inventoryText(v.operatingSystem.version, DeviceFactsLimitsV1.osVersionUtf8Bytes),
      inventoryText(v.operatingSystem.build, DeviceFactsLimitsV1.osBuildUtf8Bytes),
      valid(v.hardware), valid(v.runtime, collected),
      inventoryText(v.security.xprotectVersion, DeviceFactsLimitsV1.xprotectVersionUtf8Bytes)
    else { return false }
    guard let profiles = v.configurationProfiles else { return true }
    guard UInt64(profiles.count) <= DeviceFactsLimitsV1.maximumConfigurationProfiles else { return false }
    var seen = Set<String>()
    for p in profiles {
      guard inventoryText(p.identifier, DeviceFactsLimitsV1.profileIdentifierUtf8Bytes),
        inventoryText(p.uuid, DeviceFactsLimitsV1.profileUuidUtf8Bytes),
        inventoryText(p.displayName, DeviceFactsLimitsV1.profileDisplayNameUtf8Bytes),
        inventoryText(p.organization, DeviceFactsLimitsV1.profileOrganizationUtf8Bytes),
        seen.insert(p.scope.rawValue + "\u{0}" + p.uuid).inserted
      else { return false }
      if let at = p.installedAt {
        guard let date = inventoryDate(at), date <= collected else { return false }
      }
    }
    return true
  }
  private static func valid(_ v: LinuxDeviceFactsV3) -> Bool {
    guard v.hashRevision == "brewmdm.device-facts/v3", v.platform == .linux, let collected = inventoryDate(v.collectedAt),
      v.operatingSystem.name == "Linux",
      inventoryText(v.operatingSystem.distributionId, DeviceFactsLimitsV3.distributionIdUtf8Bytes),
      inventoryText(v.operatingSystem.version, DeviceFactsLimitsV1.osVersionUtf8Bytes),
      inventoryText(v.operatingSystem.kernelRelease, DeviceFactsLimitsV3.kernelReleaseUtf8Bytes),
      valid(v.hardware), v.hardware.marketingName == nil, v.hardware.serialNumber == nil,
      valid(v.runtime, collected)
    else { return false }
    return v.operatingSystem.distributionId?.utf8.allSatisfy(distributionIdByte) ?? true
  }
  private static func distributionIdByte(_ byte: UInt8) -> Bool {
    (0x61...0x7a).contains(byte) || (0x30...0x39).contains(byte) || byte == 0x2d || byte == 0x2e || byte == 0x5f
  }
  private static func valid(_ h: DeviceHardwareV1) -> Bool {
    guard inventoryText(h.modelIdentifier, DeviceFactsLimitsV1.modelIdentifierUtf8Bytes),
      inventoryText(h.marketingName, DeviceFactsLimitsV1.marketingNameUtf8Bytes),
      inventoryText(h.chip, DeviceFactsLimitsV1.chipUtf8Bytes),
      inventoryText(h.serialNumber, DeviceFactsLimitsV1.serialNumberUtf8Bytes)
    else { return false }
    for n in [h.physicalMemoryBytes, h.storageCapacityBytes, h.storageFreeBytes] {
      if let n, n > DeviceFactsLimitsV1.maximumByteQuantity { return false }
    }
    if let free = h.storageFreeBytes, let capacity = h.storageCapacityBytes, free > capacity { return false }
    return true
  }
  private static func valid(_ r: DeviceRuntimeV1, _ collected: Date) -> Bool {
    guard inventoryText(r.locale, DeviceFactsLimitsV1.localeUtf8Bytes), inventoryText(r.timeZone, DeviceFactsLimitsV1.timeZoneUtf8Bytes) else { return false }
    if let n = r.uptimeSeconds, n > DeviceFactsLimitsV1.maximumUptimeSeconds { return false }
    guard let boot = r.lastBootAt else { return true }
    guard let date = inventoryDate(boot) else { return false }
    return date <= collected
  }
}
private let attributeTypes:Set<CustomAttributeValueTypeV1>=[.string,.integer,.boolean,.dateTime]
public enum CustomAttributesProtocolV1 {
  public static func decodeDefinitions(_ data:Data)throws->CustomAttributeDefinitionsV1 { let root=try inventoryPreflight(data,CustomAttributesLimitsV1.outerIngressBytes,CustomAttributesLimitsV1.nestingDepth,CustomAttributesLimitsV1.aggregateJsonNodes);guard inventoryExact(root,Set(["hashRevision","revision","issuedAt","definitions"])) != nil,inventoryExactArray(root["definitions"],Set(["definitionId","name","valueType"])) != nil else{throw DeviceInventoryProtocolError.invalidRecord};do{let v=try JSONDecoder().decode(CustomAttributeDefinitionsV1.self,from:data);var ids=Set<String>();guard v.hashRevision=="brewmdm.custom-attribute-definitions/v1",v.revision<=CustomAttributesLimitsV1.maximumRevision,inventoryDate(v.issuedAt) != nil,UInt64(v.definitions.count)<=CustomAttributesLimitsV1.maximumDefinitions,v.definitions.allSatisfy({UUID(uuidString:$0.definitionId) != nil && ids.insert($0.definitionId).inserted && inventoryText($0.name,CustomAttributesLimitsV1.definitionNameUtf8Bytes)&&attributeTypes.contains($0.valueType)})else{throw DeviceInventoryProtocolError.invalidRecord};return v}catch{throw DeviceInventoryProtocolError.invalidRecord}}
  public static func decodeValues(_ data:Data)throws->CustomAttributeValuesV1 { let root=try inventoryPreflight(data,CustomAttributesLimitsV1.outerIngressBytes,CustomAttributesLimitsV1.nestingDepth,CustomAttributesLimitsV1.aggregateJsonNodes);guard inventoryExact(root,Set(["hashRevision","collectedAt","values"])) != nil,inventoryExactArray(root["values"],Set(["definitionId","valueType","value"])) != nil else{throw DeviceInventoryProtocolError.invalidRecord};do{let v=try JSONDecoder().decode(CustomAttributeValuesV1.self,from:data);var ids=Set<String>();guard v.hashRevision=="brewmdm.custom-attribute-values/v1",inventoryDate(v.collectedAt) != nil,UInt64(v.values.count)<=CustomAttributesLimitsV1.maximumValues,v.values.allSatisfy({UUID(uuidString:$0.definitionId) != nil && ids.insert($0.definitionId).inserted && valid($0)})else{throw DeviceInventoryProtocolError.invalidRecord};return v}catch{throw DeviceInventoryProtocolError.invalidRecord}}
  private static func valid(_ v:CustomAttributeValueV1)->Bool { switch(v.valueType,v.value){case(_, .null):return true;case(.string,.string(let s)):return UInt64(s.utf8.count)<=CustomAttributesLimitsV1.stringValueUtf8Bytes;case(.dateTime,.string(let s)):return inventoryDate(s) != nil && UInt64(s.utf8.count)<=CustomAttributesLimitsV1.stringValueUtf8Bytes;case(.integer,.integer(let n)):return n >= -Int64(CustomAttributesLimitsV1.maximumIntegerMagnitude) && n <= Int64(CustomAttributesLimitsV1.maximumIntegerMagnitude);case(.boolean,.boolean):return true;default:return false} }
}
public enum HomebrewDependencyEdgesProtocolV1 {
  public static func decode(_ data:Data)throws->HomebrewDependencyEdgesV1 { let root=try inventoryPreflight(data,HomebrewDependencyEdgesLimitsV1.outerIngressBytes,HomebrewDependencyEdgesLimitsV1.nestingDepth,HomebrewDependencyEdgesLimitsV1.aggregateJsonNodes);guard inventoryExact(root,Set(["hashRevision","collectedAt","packages"])) != nil,inventoryDependencyPackages(root["packages"]) else{throw DeviceInventoryProtocolError.invalidRecord};do{let v=try JSONDecoder().decode(HomebrewDependencyEdgesV1.self,from:data);var packages=Set<HomebrewFormulaIdentityV1>();guard v.hashRevision=="brewmdm.homebrew-dependency-edges/v1",inventoryDate(v.collectedAt) != nil,UInt64(v.packages.count)<=HomebrewDependencyEdgesLimitsV1.maximumPackageRecords,v.packages.allSatisfy({packages.insert($0.identity).inserted && identity($0.identity) && UInt64($0.declaredDependencies.count)<=HomebrewDependencyEdgesLimitsV1.maximumEdgesPerPackage && UInt64($0.installedDependencies.count)<=HomebrewDependencyEdgesLimitsV1.maximumEdgesPerPackage && Set($0.declaredDependencies).count==$0.declaredDependencies.count && Set($0.installedDependencies).count==$0.installedDependencies.count && $0.declaredDependencies.allSatisfy(identity) && $0.installedDependencies.allSatisfy(identity)})else{throw DeviceInventoryProtocolError.invalidRecord};return v}catch{throw DeviceInventoryProtocolError.invalidRecord}}
  private static func identity(_ v:HomebrewFormulaIdentityV1)->Bool { inventoryText(v.tap,HomebrewDependencyEdgesLimitsV1.tapUtf8Bytes) && inventoryText(v.token,HomebrewDependencyEdgesLimitsV1.tokenUtf8Bytes) && !v.token.contains("/") && (v.tap == nil || v.tap!.split(separator:"/",omittingEmptySubsequences:false).count == 2 && !v.tap!.hasPrefix("/") && !v.tap!.hasSuffix("/")) }
}
