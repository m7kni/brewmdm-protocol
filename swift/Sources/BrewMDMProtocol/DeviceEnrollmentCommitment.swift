#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public struct DeviceEnrollmentCommitmentSignedEnvelopeV1: Codable, Equatable, Sendable {
    public var protocolVersion: UInt8 = UInt8(DeviceEnrollmentCommitmentV1Limits.protocolVersion)
    public var instanceId: String
    public var proofKind: String
    public var challenge: String
    public var challengeId: String
    public var deviceId: String
    public var keyId: String
    public var deviceAuthorityVersion: UInt64
    public var expectedPolicyKeyEpoch: UInt64?
    public var platform: String
    public var homebrewPrefix: String
    public var method: String
    public var registeredRoute: String
    public var issuedAt: UInt64
    public var expiresAt: UInt64
    public var bodyDigest: String

    public init(instanceId: String, challenge: String, challengeId: String, deviceId: String, keyId: String, deviceAuthorityVersion: UInt64, expectedPolicyKeyEpoch: UInt64?, platform: String, homebrewPrefix: String, issuedAt: UInt64, expiresAt: UInt64, bodyDigest: String) {
        self.instanceId=instanceId;proofKind=DeviceEnrollmentCommitmentProtocolV1.proofKind;self.challenge=challenge;self.challengeId=challengeId;self.deviceId=deviceId;self.keyId=keyId;self.deviceAuthorityVersion=deviceAuthorityVersion;self.expectedPolicyKeyEpoch=expectedPolicyKeyEpoch;self.platform=platform;self.homebrewPrefix=homebrewPrefix;method=DeviceEnrollmentCommitmentProtocolV1.method;registeredRoute=DeviceEnrollmentCommitmentProtocolV1.registeredRoute;self.issuedAt=issuedAt;self.expiresAt=expiresAt;self.bodyDigest=bodyDigest
    }
}

public struct DeviceEnrollmentPlatformPrefixProposalV1: Codable, Equatable, Sendable {
    public static let schemaID = "urn:brewmdm:protocol:device-enrollment-platform-prefix-proposal:v1"
    public let platform: String
    public let homebrewPrefix: String

    public init(platform: String, homebrewPrefix: String) {
        self.platform = platform
        self.homebrewPrefix = homebrewPrefix
    }
}

public enum DeviceEnrollmentCommitmentProtocolError: Error, Equatable { case invalidProtocol }

public enum DeviceEnrollmentCommitmentProtocolV1 {
    public static let domain = "brewmdm.device-enrollment-commitment"
    public static let proofKind = "enrollment-commitment"
    public static let method = "POST"
    public static let registeredRoute = "/agent/v1/enrollment/complete"

    public static func buildSignedBytes(_ value: DeviceEnrollmentCommitmentSignedEnvelopeV1) throws -> Data {
        try validate(value)
        return try frame([
            Data(domain.utf8), Data([value.protocolVersion]), try uuid(value.instanceId), Data(value.proofKind.utf8),
            try fixed(value.challenge, DeviceEnrollmentCommitmentV1Limits.challengeBytes), try uuid(value.challengeId), try uuid(value.deviceId), try uuid(value.keyId),
            try integer(value.deviceAuthorityVersion), try value.expectedPolicyKeyEpoch.map(integer) ?? Data(), Data(value.platform.utf8), Data(value.homebrewPrefix.utf8), Data(value.method.utf8), Data(value.registeredRoute.utf8), try integer(value.issuedAt), try integer(value.expiresAt), try fixed(value.bodyDigest, DeviceEnrollmentCommitmentV1Limits.digestBytes),
        ])
    }

    public static func parseSignedBytes(_ data: Data) throws -> DeviceEnrollmentCommitmentSignedEnvelopeV1 {
        let values=try parseFrames(data);guard values.count==Int(DeviceEnrollmentCommitmentV1Limits.signedFrames),String(data:values[0],encoding:.ascii)==domain,values[1]==Data([UInt8(DeviceEnrollmentCommitmentV1Limits.protocolVersion)]) else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol}
        let value=DeviceEnrollmentCommitmentSignedEnvelopeV1(instanceId:try uuidText(values[2]),challenge:try encodedFixed(values[4],DeviceEnrollmentCommitmentV1Limits.challengeBytes),challengeId:try uuidText(values[5]),deviceId:try uuidText(values[6]),keyId:try uuidText(values[7]),deviceAuthorityVersion:try readInteger(values[8]),expectedPolicyKeyEpoch:values[9].isEmpty ? nil:try readInteger(values[9]),platform:try utf8(values[10]),homebrewPrefix:try utf8(values[11]),issuedAt:try readInteger(values[14]),expiresAt:try readInteger(values[15]),bodyDigest:try encodedFixed(values[16],DeviceEnrollmentCommitmentV1Limits.digestBytes))
        guard String(data:values[3],encoding:.ascii)==proofKind,String(data:values[12],encoding:.ascii)==method,String(data:values[13],encoding:.ascii)==registeredRoute else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};try validate(value);return value
    }

    public static func verifySignature(publicKey: String, signature: String, envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1) throws -> Bool {
        let key=try P256.Signing.PublicKey(x963Representation:DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey));let raw=try DeviceAuthenticationProtocolV2.validateP1363Signature(signature);let value=try P256.Signing.ECDSASignature(rawRepresentation:raw);return key.isValidSignature(value,for:try buildSignedBytes(envelope))
    }

    public static func decodeChallengeTransport(_ data: Data) throws -> [String:Any] { try decode(data,challenge:true) }
    public static func decodeSubmissionTransport(_ data: Data) throws -> [String:Any] { try decode(data,challenge:false) }
    public static func decodePlatformPrefixProposal(_ data: Data) throws -> DeviceEnrollmentPlatformPrefixProposalV1 { do { try StrictJSONPreflight.validate(data,maximumBytes:Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes),maximumNestingDepth:Int(DeviceEnrollmentCommitmentV1Limits.nestingDepth),maximumNodes:Int(DeviceEnrollmentCommitmentV1Limits.aggregateJsonNodes));guard let object=try JSONSerialization.jsonObject(with:data) as? [String:Any],Set(object.keys)==Set(["platform","homebrewPrefix"]) else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};let value=DeviceEnrollmentPlatformPrefixProposalV1(platform:text(object,"platform"),homebrewPrefix:text(object,"homebrewPrefix"));try validatePlatformPrefix(value.platform,value.homebrewPrefix);return value } catch { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol } }

    private static func decode(_ data:Data,challenge:Bool)throws->[String:Any]{do{try StrictJSONPreflight.validate(data,maximumBytes:Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes),maximumNestingDepth:Int(DeviceEnrollmentCommitmentV1Limits.nestingDepth),maximumNodes:Int(DeviceEnrollmentCommitmentV1Limits.aggregateJsonNodes));guard let value=try JSONSerialization.jsonObject(with:data) as? [String:Any] else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};let keys=challenge ? ["messageType","protocolVersion","instanceId","proofKind","challenge","challengeId","deviceId","keyId","deviceAuthorityVersion","expectedPolicyKeyEpoch","platform","homebrewPrefix","method","registeredRoute","issuedAt","expiresAt","bodyDigest"]:["messageType","protocolVersion","challenge","challengeId","deviceId","keyId","deviceAuthorityVersion","expectedPolicyKeyEpoch","platform","homebrewPrefix","bodyDigest","signature"];guard Set(value.keys)==Set(keys),number(value,"protocolVersion")==DeviceEnrollmentCommitmentV1Limits.protocolVersion else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};if challenge{guard value["messageType"] as? String=="enrollment-commitment-challenge" else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};_ = try buildSignedBytes(envelope(value))}else{guard value["messageType"] as? String=="enrollment-commitment-submission" else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};for key in ["challengeId","deviceId","keyId"]{_ = try uuid(text(value,key))};_ = try fixed(text(value,"challenge"),DeviceEnrollmentCommitmentV1Limits.challengeBytes);_ = try fixed(text(value,"bodyDigest"),DeviceEnrollmentCommitmentV1Limits.digestBytes);try positive(number(value,"deviceAuthorityVersion"));if !(value["expectedPolicyKeyEpoch"] is NSNull){try positive(number(value,"expectedPolicyKeyEpoch"))};try validatePlatformPrefix(text(value,"platform"),text(value,"homebrewPrefix"));_ = try DeviceAuthenticationProtocolV2.validateP1363Signature(text(value,"signature"))};return value}catch{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol}}
    private static func envelope(_ value:[String:Any])throws->DeviceEnrollmentCommitmentSignedEnvelopeV1{let epoch=value["expectedPolicyKeyEpoch"] is NSNull ? nil:number(value,"expectedPolicyKeyEpoch");let result=DeviceEnrollmentCommitmentSignedEnvelopeV1(instanceId:text(value,"instanceId"),challenge:text(value,"challenge"),challengeId:text(value,"challengeId"),deviceId:text(value,"deviceId"),keyId:text(value,"keyId"),deviceAuthorityVersion:number(value,"deviceAuthorityVersion"),expectedPolicyKeyEpoch:epoch,platform:text(value,"platform"),homebrewPrefix:text(value,"homebrewPrefix"),issuedAt:number(value,"issuedAt"),expiresAt:number(value,"expiresAt"),bodyDigest:text(value,"bodyDigest"));guard text(value,"proofKind")==proofKind,text(value,"method")==method,text(value,"registeredRoute")==registeredRoute else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};return result}
    private static func validate(_ value:DeviceEnrollmentCommitmentSignedEnvelopeV1)throws{guard value.protocolVersion==UInt8(DeviceEnrollmentCommitmentV1Limits.protocolVersion),value.proofKind==proofKind,value.method==method,value.registeredRoute==registeredRoute,value.issuedAt>=DeviceEnrollmentCommitmentV1Limits.minimumUnixSeconds,value.expiresAt>value.issuedAt,value.expiresAt<=DeviceEnrollmentCommitmentV1Limits.maximumUnixSeconds else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};try positive(value.deviceAuthorityVersion);if let epoch=value.expectedPolicyKeyEpoch{try positive(epoch)};try validatePlatformPrefix(value.platform,value.homebrewPrefix);_ = try uuid(value.instanceId);_ = try uuid(value.challengeId);_ = try uuid(value.deviceId);_ = try uuid(value.keyId);_ = try fixed(value.challenge,DeviceEnrollmentCommitmentV1Limits.challengeBytes);_ = try fixed(value.bodyDigest,DeviceEnrollmentCommitmentV1Limits.digestBytes)}
    private static func validatePlatformPrefix(_ platform:String,_ prefix:String)throws{guard platform=="macos" || platform=="linux",!(platform=="macos" && prefix != "/opt/homebrew"),!(platform=="linux" && prefix=="/opt/homebrew"),prefix.utf8.count<=Int(DeviceEnrollmentCommitmentV1Limits.homebrewPrefixUtf8Bytes),prefix.count>=2,prefix.first=="/",prefix.last != "/",!prefix.contains("//") else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};for component in prefix.dropFirst().split(separator:"/",omittingEmptySubsequences:false){guard !component.isEmpty,component != ".",component != "..",!component.unicodeScalars.contains(where:{$0.value==0 || $0.value<0x20 || ($0.value>=0x7f && $0.value<=0x9f)}) else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol}}}
    private static func positive(_ value:UInt64)throws{guard value>=DeviceEnrollmentCommitmentV1Limits.minimumPositiveInteger,value<=DeviceEnrollmentCommitmentV1Limits.maximumSafeInteger else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol}}
    private static func text(_ value:[String:Any],_ key:String)->String{value[key] as? String ?? ""}
    private static func number(_ value:[String:Any],_ key:String)->UInt64{guard let number=value[key] as? NSNumber,String(cString:number.objCType) != "c" else{return .max};return number.uint64Value}
    private static func fixed(_ value:String,_ size:UInt64)throws->Data{try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(value,expectedByteCount:Int(size))}
    private static func encodedFixed(_ value:Data,_ size:UInt64)throws->String{guard value.count==Int(size)else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(value)}
    private static func utf8(_ value:Data)throws->String{guard let result=String(data:value,encoding:.utf8)else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};return result}
    private static func uuid(_ value:String)throws->Data{let pattern="^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";guard value.range(of:pattern,options:.regularExpression)==value.startIndex..<value.endIndex else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};return try Data(hex:value.replacingOccurrences(of:"-",with:""))}
    private static func uuidText(_ data:Data)throws->String{guard data.count==Int(DeviceEnrollmentCommitmentV1Limits.uuidBytes)else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};let h=data.map{String(format:"%02x",$0)}.joined();return "\(h.prefix(8))-\(h.dropFirst(8).prefix(4))-\(h.dropFirst(12).prefix(4))-\(h.dropFirst(16).prefix(4))-\(h.dropFirst(20))"}
    private static func integer(_ value:UInt64)throws->Data{var output=Data(repeating:0,count:Int(DeviceEnrollmentCommitmentV1Limits.unsignedIntegerFrameBytes));var value=value;for index in output.indices.reversed(){output[index]=UInt8(truncatingIfNeeded:value);value>>=8};guard value==0 else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};return output}
    private static func readInteger(_ data:Data)throws->UInt64{guard data.count==Int(DeviceEnrollmentCommitmentV1Limits.unsignedIntegerFrameBytes)else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};let value=data.reduce(UInt64(0)){($0<<8)|UInt64($1)};guard value<=DeviceEnrollmentCommitmentV1Limits.maximumSafeInteger else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};return value}
    private static func frame(_ values:[Data])throws->Data{var output=Data();for value in values{var length=value.count;var encoded=Data(repeating:0,count:Int(DeviceEnrollmentCommitmentV1Limits.frameLengthBytes));for index in encoded.indices.reversed(){encoded[index]=UInt8(truncatingIfNeeded:length);length>>=8};guard length==0 else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};output.append(encoded);output.append(value)};return output}
    private static func parseFrames(_ data:Data)throws->[Data]{var output:[Data]=[];var offset=0;while offset<data.count{guard offset+Int(DeviceEnrollmentCommitmentV1Limits.frameLengthBytes)<=data.count else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};let length=data[offset..<offset+Int(DeviceEnrollmentCommitmentV1Limits.frameLengthBytes)].reduce(0){$0*256+Int($1)};offset+=Int(DeviceEnrollmentCommitmentV1Limits.frameLengthBytes);guard offset+length<=data.count else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};output.append(data[offset..<offset+length]);offset+=length};return output}
}

private extension Data { init(hex:String)throws{guard hex.count.isMultiple(of:2)else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};self.init();var index=hex.startIndex;while index<hex.endIndex{let next=hex.index(index,offsetBy:2);guard let byte=UInt8(hex[index..<next],radix:16)else{throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol};append(byte);index=next}} }
