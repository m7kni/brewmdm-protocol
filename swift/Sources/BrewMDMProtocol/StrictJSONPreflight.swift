import Foundation

enum StrictJSONPreflight {
    /// Refusals beyond the JSON grammar. A caller opts in to each one it needs.
    struct StringRules: OptionSet {
        let rawValue: Int

        /// Refuses an escaped UTF-16 surrogate that is not half of a high-then-low pair.
        static let pairedSurrogates = StringRules(rawValue: 1 << 0)
        /// Refuses an escape that spells a Unicode noncharacter.
        static let noNoncharacterEscapes = StringRules(rawValue: 1 << 1)
        /// Refuses a member name written with any escape.
        static let plainMemberNames = StringRules(rawValue: 1 << 2)
    }

    static func validate(
        _ data: Data,
        maximumBytes: Int,
        maximumNestingDepth: Int = HomebrewInventoryLimits.maximumJSONNestingDepth,
        maximumNodes: Int = HomebrewInventoryLimits.maximumJSONNodes,
        canonicalUnsignedIntegerMemberNames: Set<Data> = [],
        canonicalNullableUnsignedIntegerMemberNames: Set<Data> = [],
        canonicalUnsignedIntegerOrStringMemberNames: Set<Data> = [],
        jsonNumberMemberNames: Set<Data> = [],
        canonicalUnsignedIntegersEverywhere: Bool = false,
        exactRootObjectMemberNames: Set<Data>? = nil,
        stringRules: StringRules = []
    ) throws {
        guard data.count <= maximumBytes else {
            throw HomebrewInventoryProtocolError(.limitExceeded)
        }
        guard String(data: data, encoding: .utf8) != nil else {
            throw HomebrewInventoryProtocolError(.invalidJSON)
        }

        var parser = JSONPreflightParser(
            bytes: Array(data), maximumNestingDepth: maximumNestingDepth,
            maximumNodes: maximumNodes,
            canonicalUnsignedIntegerMemberNames: canonicalUnsignedIntegerMemberNames,
            canonicalNullableUnsignedIntegerMemberNames: canonicalNullableUnsignedIntegerMemberNames,
            canonicalUnsignedIntegerOrStringMemberNames: canonicalUnsignedIntegerOrStringMemberNames,
            jsonNumberMemberNames: jsonNumberMemberNames,
            canonicalUnsignedIntegersEverywhere: canonicalUnsignedIntegersEverywhere,
            exactRootObjectMemberNames: exactRootObjectMemberNames,
            stringRules: stringRules
        )
        try parser.parseDocument()
    }
}

private struct JSONPreflightParser {
    private let bytes: [UInt8]
    private var position = 0
    private var nodeCount = 0
    private let maximumNestingDepth: Int
    private let maximumNodes: Int
    private let canonicalUnsignedIntegerMemberNames: Set<Data>
    private let canonicalNullableUnsignedIntegerMemberNames: Set<Data>
    private let canonicalUnsignedIntegerOrStringMemberNames: Set<Data>
    private let jsonNumberMemberNames: Set<Data>
    private let canonicalUnsignedIntegersEverywhere: Bool
    private let exactRootObjectMemberNames: Set<Data>?
    private let stringRules: StrictJSONPreflight.StringRules

    init(
        bytes: [UInt8], maximumNestingDepth: Int, maximumNodes: Int,
        canonicalUnsignedIntegerMemberNames: Set<Data>,
        canonicalNullableUnsignedIntegerMemberNames: Set<Data>,
        canonicalUnsignedIntegerOrStringMemberNames: Set<Data>,
        jsonNumberMemberNames: Set<Data>,
        canonicalUnsignedIntegersEverywhere: Bool, exactRootObjectMemberNames: Set<Data>?,
        stringRules: StrictJSONPreflight.StringRules
    ) {
        self.bytes = bytes
        self.maximumNestingDepth = maximumNestingDepth
        self.maximumNodes = maximumNodes
        self.canonicalUnsignedIntegerMemberNames = canonicalUnsignedIntegerMemberNames
        self.canonicalNullableUnsignedIntegerMemberNames = canonicalNullableUnsignedIntegerMemberNames
        self.canonicalUnsignedIntegerOrStringMemberNames = canonicalUnsignedIntegerOrStringMemberNames
        self.jsonNumberMemberNames = jsonNumberMemberNames
        self.canonicalUnsignedIntegersEverywhere = canonicalUnsignedIntegersEverywhere
        self.exactRootObjectMemberNames = exactRootObjectMemberNames
        self.stringRules = stringRules
    }

    mutating func parseDocument() throws {
        skipWhitespace()
        if exactRootObjectMemberNames != nil, currentByte != 0x7B { throw invalidJSON() }
        try parseValue(containerDepth: 0)
        skipWhitespace()
        guard position == bytes.count else { throw invalidJSON() }
    }

    private mutating func parseValue(
        containerDepth: Int,
        canonicalUnsignedInteger: Bool = false,
        canonicalNullableUnsignedInteger: Bool = false,
        canonicalUnsignedIntegerOrString: Bool = false,
        jsonNumber: Bool = false
    ) throws {
        nodeCount += 1
        guard nodeCount <= maximumNodes else {
            throw HomebrewInventoryProtocolError(.limitExceeded)
        }
        if canonicalUnsignedInteger {
            try parseCanonicalUnsignedInteger()
            return
        }
        if canonicalNullableUnsignedInteger {
            if currentByte == 0x6E {
                try consumeLiteral([0x6E, 0x75, 0x6C, 0x6C])
            } else {
                try parseCanonicalUnsignedInteger()
            }
            return
        }
        if canonicalUnsignedIntegerOrString {
            if currentByte == 0x22 {
                _ = try parseString(collect: false)
            } else {
                try parseCanonicalUnsignedInteger()
            }
            return
        }
        guard let byte = currentByte else { throw invalidJSON() }
        if jsonNumber {
            guard byte == 0x2D || (0x30 ... 0x39).contains(byte) else { throw invalidJSON() }
            try parseNumber()
            return
        }

        switch byte {
        case 0x7B:
            try parseObject(parentDepth: containerDepth)
        case 0x5B:
            try parseArray(parentDepth: containerDepth)
        case 0x22:
            _ = try parseString(collect: false)
        case 0x74:
            try consumeLiteral([0x74, 0x72, 0x75, 0x65])
        case 0x66:
            try consumeLiteral([0x66, 0x61, 0x6C, 0x73, 0x65])
        case 0x6E:
            try consumeLiteral([0x6E, 0x75, 0x6C, 0x6C])
        case 0x2D, 0x30 ... 0x39:
            if canonicalUnsignedIntegersEverywhere {
                try parseCanonicalUnsignedInteger()
            } else {
                try parseNumber()
            }
        default:
            throw invalidJSON()
        }
    }

    private mutating func parseObject(parentDepth: Int) throws {
        let depth = parentDepth + 1
        guard depth <= maximumNestingDepth else {
            throw HomebrewInventoryProtocolError(.limitExceeded)
        }
        position += 1
        skipWhitespace()
        // Check decoded key bytes before Foundation can coalesce canonically equivalent strings.
        let required = parentDepth == 0 ? exactRootObjectMemberNames : nil
        if consume(0x7D) {
            if let required, !required.isEmpty { throw invalidJSON() }
            return
        }

        var memberNames = Set<Data>()
        while true {
            guard currentByte == 0x22 else { throw invalidJSON() }
            let nameStart = position
            let memberName = try parseString(collect: true)
            if stringRules.contains(.plainMemberNames), bytes[nameStart..<position].contains(0x5C) {
                throw invalidJSON()
            }
            guard memberNames.insert(memberName).inserted else {
                throw HomebrewInventoryProtocolError(.duplicateKey)
            }
            skipWhitespace()
            guard consume(0x3A) else { throw invalidJSON() }
            skipWhitespace()
            try parseValue(
                containerDepth: depth,
                canonicalUnsignedInteger: canonicalUnsignedIntegerMemberNames.contains(memberName),
                canonicalNullableUnsignedInteger: canonicalNullableUnsignedIntegerMemberNames.contains(memberName),
                canonicalUnsignedIntegerOrString: canonicalUnsignedIntegerOrStringMemberNames.contains(memberName),
                jsonNumber: jsonNumberMemberNames.contains(memberName)
            )
            skipWhitespace()
            if consume(0x7D) {
                if let required, memberNames != required { throw invalidJSON() }
                return
            }
            guard consume(0x2C) else { throw invalidJSON() }
            skipWhitespace()
        }
    }

    private mutating func parseArray(parentDepth: Int) throws {
        let depth = parentDepth + 1
        guard depth <= maximumNestingDepth else {
            throw HomebrewInventoryProtocolError(.limitExceeded)
        }
        position += 1
        skipWhitespace()
        if consume(0x5D) { return }

        while true {
            try parseValue(containerDepth: depth)
            skipWhitespace()
            if consume(0x5D) { return }
            guard consume(0x2C) else { throw invalidJSON() }
            skipWhitespace()
        }
    }

    private mutating func parseString(collect: Bool) throws -> Data {
        guard consume(0x22) else { throw invalidJSON() }
        var result: [UInt8] = []

        while let byte = currentByte {
            position += 1
            switch byte {
            case 0x22:
                return collect ? Data(result) : Data()
            case 0x00 ... 0x1F:
                throw invalidJSON()
            case 0x5C:
                guard let escaped = currentByte else { throw invalidJSON() }
                position += 1
                switch escaped {
                case 0x22, 0x2F, 0x5C:
                    if collect { result.append(escaped) }
                case 0x62:
                    if collect { result.append(0x08) }
                case 0x66:
                    if collect { result.append(0x0C) }
                case 0x6E:
                    if collect { result.append(0x0A) }
                case 0x72:
                    if collect { result.append(0x0D) }
                case 0x74:
                    if collect { result.append(0x09) }
                case 0x75:
                    try appendUnicodeEscape(to: &result, collect: collect)
                default:
                    throw invalidJSON()
                }
            default:
                if collect { result.append(byte) }
            }
        }
        throw invalidJSON()
    }

    private mutating func appendUnicodeEscape(to result: inout [UInt8], collect: Bool) throws {
        let first = try parseHexQuad()
        let scalarValue: UInt32?
        if (0xD800 ... 0xDBFF).contains(first) {
            let savedPosition = position
            if consume(0x5C), consume(0x75) {
                let second = try parseHexQuad()
                if (0xDC00 ... 0xDFFF).contains(second) {
                    scalarValue = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                } else {
                    position = savedPosition
                    scalarValue = nil
                }
            } else {
                position = savedPosition
                scalarValue = nil
            }
        } else if (0xDC00 ... 0xDFFF).contains(first) {
            scalarValue = nil
        } else {
            scalarValue = first
        }
        if scalarValue == nil, stringRules.contains(.pairedSurrogates) { throw invalidJSON() }
        if let scalarValue, stringRules.contains(.noNoncharacterEscapes), isNoncharacter(scalarValue) {
            throw invalidJSON()
        }
        guard collect else { return }
        if let scalarValue, let scalar = UnicodeScalar(scalarValue) {
            result.append(contentsOf: String(scalar).utf8)
        } else {
            // Raw UTF-8 cannot contain 0xFF, so this marker preserves an unpaired
            // UTF-16 code unit for duplicate-name comparison without collision.
            result.append(0xFF)
            result.append(UInt8((first >> 8) & 0xFF))
            result.append(UInt8(first & 0xFF))
        }
    }

    private func isNoncharacter(_ scalar: UInt32) -> Bool {
        (0xFDD0 ... 0xFDEF).contains(scalar) || scalar & 0xFFFE == 0xFFFE
    }

    private mutating func parseHexQuad() throws -> UInt32 {
        var value: UInt32 = 0
        for _ in 0..<4 {
            guard let byte = currentByte, let digit = hexValue(byte) else { throw invalidJSON() }
            position += 1
            value = (value << 4) | digit
        }
        return value
    }

    private func hexValue(_ byte: UInt8) -> UInt32? {
        switch byte {
        case 0x30 ... 0x39: UInt32(byte - 0x30)
        case 0x41 ... 0x46: UInt32(byte - 0x41 + 10)
        case 0x61 ... 0x66: UInt32(byte - 0x61 + 10)
        default: nil
        }
    }

    private mutating func parseNumber() throws {
        if consume(0x2D), currentByte == nil { throw invalidJSON() }

        if consume(0x30) {
            if let byte = currentByte, (0x30 ... 0x39).contains(byte) { throw invalidJSON() }
        } else {
            guard let byte = currentByte, (0x31 ... 0x39).contains(byte) else {
                throw invalidJSON()
            }
            position += 1
            while let byte = currentByte, (0x30 ... 0x39).contains(byte) { position += 1 }
        }

        if consume(0x2E) {
            guard let byte = currentByte, (0x30 ... 0x39).contains(byte) else {
                throw invalidJSON()
            }
            while let byte = currentByte, (0x30 ... 0x39).contains(byte) { position += 1 }
        }

        if currentByte == 0x65 || currentByte == 0x45 {
            position += 1
            if currentByte == 0x2B || currentByte == 0x2D { position += 1 }
            guard let byte = currentByte, (0x30 ... 0x39).contains(byte) else {
                throw invalidJSON()
            }
            while let byte = currentByte, (0x30 ... 0x39).contains(byte) { position += 1 }
        }
    }

    private mutating func parseCanonicalUnsignedInteger() throws {
        if consume(0x30) {
            if let byte = currentByte, (0x30 ... 0x39).contains(byte) { throw invalidJSON() }
            return
        }
        guard let byte = currentByte, (0x31 ... 0x39).contains(byte) else {
            throw invalidJSON()
        }
        position += 1
        while let byte = currentByte, (0x30 ... 0x39).contains(byte) { position += 1 }
    }

    private mutating func consumeLiteral(_ literal: [UInt8]) throws {
        guard position + literal.count <= bytes.count,
              Array(bytes[position..<(position + literal.count)]) == literal
        else {
            throw invalidJSON()
        }
        position += literal.count
    }

    private mutating func skipWhitespace() {
        while let byte = currentByte,
              byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
        {
            position += 1
        }
    }

    private mutating func consume(_ byte: UInt8) -> Bool {
        guard currentByte == byte else { return false }
        position += 1
        return true
    }

    private var currentByte: UInt8? {
        position < bytes.count ? bytes[position] : nil
    }

    private func invalidJSON() -> HomebrewInventoryProtocolError {
        HomebrewInventoryProtocolError(.invalidJSON)
    }
}
