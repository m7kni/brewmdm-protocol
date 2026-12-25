/// Pure version ordering only: no package identity or admission authority is implied.
public enum PackageVersionOrderV1 {
    public static func compareUTF8(kind: String, left: [UInt8], right: [UInt8]) -> PackageVersionComparisonV1 {
        guard kind == "formula" || kind == "cask" else { return refusal(.unknownKind) }
        // Failable decoding preserves the distinction between malformed bytes and valid non-ASCII.
        guard let lhs = strictUTF8(left),
            let rhs = strictUTF8(right)
        else { return refusal(.invalidText) }
        return compare(kind: kind, left: lhs, right: rhs)
    }

    public static func compare(kind: String, left: String, right: String) -> PackageVersionComparisonV1 {
        guard kind == "formula" || kind == "cask" else { return refusal(.unknownKind) }
        let texts = [left, right]
        if texts.contains(where: {
            $0.isEmpty
                || $0.unicodeScalars.contains(where: {
                    $0.value <= 0x1f || (0x7f...0x9f).contains($0.value)
                })
        }) {
            return refusal(.invalidText)
        }
        if texts.contains(where: { UInt64($0.utf8.count) > PackageVersionOrderLimitsV1.comparisonTextUtf8Bytes }) {
            return refusal(.versionTooLong)
        }
        if texts.contains(where: {
            $0.utf8.elementsEqual("latest".utf8) || $0.utf8.elementsEqual("HEAD".utf8)
                || $0.utf8.starts(with: "HEAD-".utf8)
        }) {
            return refusal(.floatingVersion)
        }
        guard let lhs = parse(left, formula: kind == "formula"),
            let rhs = parse(right, formula: kind == "formula")
        else { return refusal(.unsupportedSyntax) }
        let maximum = Array(String(PackageVersionOrderLimitsV1.maximumFormulaRevision).utf8)
        if decimalOrder(lhs.revision, maximum) == .greater || decimalOrder(rhs.revision, maximum) == .greater {
            return refusal(.revisionOutOfRange)
        }
        for index in 0..<max(lhs.core.count, rhs.core.count) {
            let a = index < lhs.core.count ? lhs.core[index] : []
            let b = index < rhs.core.count ? rhs.core[index] : []
            let relation = decimalOrder(a, b)
            if relation != .equal { return PackageVersionComparisonV1(relation: relation, reason: .none) }
        }
        return PackageVersionComparisonV1(relation: decimalOrder(lhs.revision, rhs.revision), reason: .none)
    }

    private static func strictUTF8(_ bytes: [UInt8]) -> String? {
        var decoder = UTF8()
        var input = bytes.makeIterator()
        var scalars = String.UnicodeScalarView()
        while true {
            switch decoder.decode(&input) {
            case .scalarValue(let scalar): scalars.append(scalar)
            case .emptyInput: return String(scalars)
            case .error: return nil
            }
        }
    }

    private struct Parsed {
        var core: [[UInt8]]
        var revision: [UInt8]
    }

    private static func significant(_ digits: ArraySlice<UInt8>) -> [UInt8] {
        Array(digits.drop(while: { $0 == 48 }))
    }

    private static func parse(_ text: String, formula: Bool) -> Parsed? {
        let parts = Array(text.utf8).split(separator: 95, omittingEmptySubsequences: false)
        guard parts.count == 1 || (formula && parts.count == 2) else { return nil }
        let components = parts[0].split(separator: 46, omittingEmptySubsequences: false)
        guard components.allSatisfy({ !$0.isEmpty && $0.allSatisfy({ (48...57).contains($0) }) }) else { return nil }
        var revision: [UInt8] = []
        if parts.count == 2 {
            guard !parts[1].isEmpty && parts[1].allSatisfy({ (48...57).contains($0) }) else { return nil }
            revision = significant(parts[1])
        }
        return Parsed(core: components.map(significant), revision: revision)
    }

    // Decimal magnitude is unbounded by machine integer precision; normalized zero is empty.
    private static func decimalOrder(_ left: [UInt8], _ right: [UInt8]) -> PackageVersionRelationV1 {
        if left.count != right.count { return left.count < right.count ? .less : .greater }
        if left == right { return .equal }
        return left.lexicographicallyPrecedes(right) ? .less : .greater
    }

    private static func refusal(_ reason: PackageVersionReasonV1) -> PackageVersionComparisonV1 {
        PackageVersionComparisonV1(relation: .incomparable, reason: reason)
    }
}
