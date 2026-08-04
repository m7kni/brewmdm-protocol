import CryptoKit
import Foundation

public func buildHomebrewDependencyPlanBytesV1(
    operation: HomebrewPolicyOperationV1,
    target: String,
    identities: [String]
) throws -> Data {
    guard isHomebrewDependencyPlanIdentity(target) else {
        throw EffectivePolicyProtocolError.invalidEnvelope
    }

    var targetSeen = false
    for (index, identity) in identities.enumerated() {
        guard isHomebrewDependencyPlanIdentity(identity) else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
        if index > identities.startIndex {
            let previous = identities[identities.index(before: index)]
            guard previous.utf8.lexicographicallyPrecedes(identity.utf8) else {
                throw EffectivePolicyProtocolError.invalidEnvelope
            }
        }
        targetSeen = targetSeen || identity == target
    }
    guard targetSeen else {
        throw EffectivePolicyProtocolError.invalidEnvelope
    }

    return try frameHomebrewDependencyPlan([
        Data(HomebrewDependencyPlanProtocolV1.domain.utf8),
        Data([HomebrewDependencyPlanProtocolV1.protocolVersion]),
        Data(operation.rawValue.utf8),
        Data(target.utf8),
    ] + identities.map { Data($0.utf8) })
}

public func hashHomebrewDependencyPlanV1(
    operation: HomebrewPolicyOperationV1,
    target: String,
    identities: [String]
) throws -> Data {
    Data(CryptoKit.SHA256.hash(data: try buildHomebrewDependencyPlanBytesV1(
        operation: operation,
        target: target,
        identities: identities
    )))
}

private func isHomebrewDependencyPlanIdentity(_ value: String) -> Bool {
    guard value.utf8.count <= EffectivePolicyV2SchemaV2.effectivePolicyPackageIdentityMaxLength,
          let expression = try? NSRegularExpression(
            pattern: EffectivePolicyV2SchemaV2.effectivePolicyPackageIdentityPattern
          )
    else {
        return false
    }
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    return expression.firstMatch(in: value, range: range)?.range == range
}

private func frameHomebrewDependencyPlan(_ frames: [Data]) throws -> Data {
    let width = EffectivePolicyV2Generated.frameLengthBytes
    guard width <= MemoryLayout<UInt64>.size else {
        throw EffectivePolicyProtocolError.invalidEnvelope
    }
    var output = Data()
    for frame in frames {
        let encodedLength = withUnsafeBytes(of: UInt64(frame.count).bigEndian, Data.init)
        let discarded = encodedLength.dropLast(width)
        guard discarded.allSatisfy({ $0 == 0 }) else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
        output.append(encodedLength.suffix(width))
        output.append(frame)
    }
    return output
}
