import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public func buildHomebrewDependencyPlanBytesV1(
    operation: HomebrewPolicyOperationV1,
    target: String,
    identities: [String]
) throws -> Data {
    guard operation != .tapAdd, isHomebrewDependencyPlanIdentity(target) else {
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

    return try frameHomebrewDependencyPlan(
        [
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
    Data(
        BrewMDMCryptoSHA256.hash(
            data: try buildHomebrewDependencyPlanBytesV1(
                operation: operation,
                target: target,
                identities: identities
            )))
}

public func canonicalizeHomebrewPackageReferencesV1(
    _ references: [HomebrewPackageReferenceV1]
) throws -> [HomebrewPackageReferenceV1] {
    let canonical = references.sorted { compareHomebrewPackageReferencesV1($0, $1) < 0 }
    for (index, reference) in canonical.enumerated() {
        guard isHomebrewPackageReferenceV1(reference),
            index == canonical.startIndex || compareHomebrewPackageReferencesV1(canonical[index - 1], reference) != 0
        else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
    }
    return canonical
}

public func buildHomebrewDependencyPlanBytesV2(
    operation: HomebrewPolicyOperationV1,
    target: HomebrewPackageReferenceV1,
    references: [HomebrewPackageReferenceV1]
) throws -> Data {
    guard operation != .tapAdd, isHomebrewPackageReferenceV1(target) else {
        throw EffectivePolicyProtocolError.invalidEnvelope
    }
    var targetSeen = false
    for (index, reference) in references.enumerated() {
        guard isHomebrewPackageReferenceV1(reference),
            index == references.startIndex || compareHomebrewPackageReferencesV1(references[index - 1], reference) < 0
        else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
        targetSeen = targetSeen || reference == target
    }
    guard targetSeen else { throw EffectivePolicyProtocolError.invalidEnvelope }
    return try frameHomebrewDependencyPlan(
        [
            Data(HomebrewDependencyPlanProtocolV1.domain.utf8),
            Data([HomebrewDependencyPlanProtocolV1.protocolVersionV2]),
            Data(operation.rawValue.utf8),
            Data(target.kind.rawValue.utf8),
            Data(target.identity.utf8),
        ] + references.flatMap { [Data($0.kind.rawValue.utf8), Data($0.identity.utf8)] })
}

public func hashHomebrewDependencyPlanV2(
    operation: HomebrewPolicyOperationV1,
    target: HomebrewPackageReferenceV1,
    references: [HomebrewPackageReferenceV1]
) throws -> Data {
    Data(
        BrewMDMCryptoSHA256.hash(
            data: try buildHomebrewDependencyPlanBytesV2(
                operation: operation, target: target, references: references
            )))
}

public func buildHomebrewDependencyPlanBytesV3(
    operation: HomebrewPolicyOperationV1,
    target: HomebrewDependencyPlanTargetV1,
    references: [HomebrewPackageReferenceV1]
) throws -> Data {
    if operation == .tapAdd {
        guard target.kind == .tap,
            isHomebrewDependencyPlanTapIdentity(target.identity),
            references.isEmpty
        else { throw EffectivePolicyProtocolError.invalidEnvelope }
    } else {
        guard target.kind != .tap, isHomebrewDependencyPlanIdentity(target.identity) else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
        var targetSeen = false
        for (index, reference) in references.enumerated() {
            guard isHomebrewPackageReferenceV1(reference),
                index == references.startIndex
                    || compareHomebrewPackageReferencesV1(references[index - 1], reference) < 0
            else { throw EffectivePolicyProtocolError.invalidEnvelope }
            targetSeen = targetSeen || (target.kind.rawValue == reference.kind.rawValue && target.identity == reference.identity)
        }
        guard targetSeen else { throw EffectivePolicyProtocolError.invalidEnvelope }
    }
    return try frameHomebrewDependencyPlan(
        [
            Data(HomebrewDependencyPlanProtocolV1.domain.utf8),
            Data([HomebrewDependencyPlanProtocolV1.protocolVersionV3]),
            Data(operation.rawValue.utf8),
            Data(target.kind.rawValue.utf8),
            Data(target.identity.utf8),
        ] + references.flatMap { [Data($0.kind.rawValue.utf8), Data($0.identity.utf8)] })
}

public func hashHomebrewDependencyPlanV3(
    operation: HomebrewPolicyOperationV1,
    target: HomebrewDependencyPlanTargetV1,
    references: [HomebrewPackageReferenceV1]
) throws -> Data {
    Data(
        BrewMDMCryptoSHA256.hash(
            data: try buildHomebrewDependencyPlanBytesV3(
                operation: operation, target: target, references: references
            )))
}

private func isHomebrewPackageReferenceV1(_ value: HomebrewPackageReferenceV1) -> Bool {
    isHomebrewDependencyPlanIdentity(value.identity)
}

private func compareHomebrewPackageReferencesV1(
    _ left: HomebrewPackageReferenceV1, _ right: HomebrewPackageReferenceV1
) -> Int {
    if left.kind.rawValue != right.kind.rawValue {
        return left.kind.rawValue.utf8.lexicographicallyPrecedes(right.kind.rawValue.utf8) ? -1 : 1
    }
    if left.identity == right.identity { return 0 }
    return left.identity.utf8.lexicographicallyPrecedes(right.identity.utf8) ? -1 : 1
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

private func isHomebrewDependencyPlanTapIdentity(_ value: String) -> Bool {
    value.utf8.count <= TapOperationLimitsV1.tapNameUTF8Bytes
        && fullyMatches(value, "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}$")
}

private func frameHomebrewDependencyPlan(_ frames: [Data]) throws -> Data {
    let width = EffectivePolicyV2Generated.frameLengthBytes
    guard width <= MemoryLayout<UInt64>.size else {
        throw EffectivePolicyProtocolError.invalidEnvelope
    }
    var output = Data()
    for frame in frames {
        var remainingLength = frame.count
        var encodedLength = Data(repeating: 0, count: width)
        for index in encodedLength.indices.reversed() {
            encodedLength[index] = UInt8(truncatingIfNeeded: remainingLength)
            remainingLength >>= UInt8.bitWidth
        }
        guard remainingLength == 0 else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
        output.append(encodedLength)
        output.append(frame)
    }
    return output
}
