import Foundation

enum WireCodec {
    static func frame(
        _ fields: [Data], lengthBytes: Int, invalid: @autoclosure () -> any Error
    ) throws -> Data {
        var result = Data()
        for field in fields {
            let (prefix, remainder) = unsignedBytes(UInt64(field.count), width: lengthBytes)
            guard remainder == 0 else { throw invalid() }
            result.append(prefix)
            result.append(field)
        }
        return result
    }

    static func unsigned(_ value: UInt64) -> Data {
        truncatingUnsigned(value, width: MemoryLayout<UInt64>.size)
    }

    static func truncatingUnsigned(_ value: UInt64, width: Int) -> Data {
        unsignedBytes(value, width: width).bytes
    }

    static func unsigned(
        _ value: UInt64, width: Int, invalid: @autoclosure () -> any Error
    ) throws -> Data {
        let (bytes, remainder) = unsignedBytes(value, width: width)
        guard remainder == 0 else { throw invalid() }
        return bytes
    }

    private static func unsignedBytes(_ value: UInt64, width: Int) -> (bytes: Data, remainder: UInt64) {
        var remainder = value
        var bytes = Data(repeating: 0, count: width)
        for index in bytes.indices.reversed() {
            bytes[index] = UInt8(truncatingIfNeeded: remainder)
            remainder >>= UInt8.bitWidth
        }
        return (bytes, remainder)
    }

    static func readUnsigned(_ bytes: Data) -> UInt64 {
        bytes.reduce(UInt64(0)) { ($0 << UInt8.bitWidth) | UInt64($1) }
    }

    static func canonicalUUID(_ text: String) -> Data? {
        guard let uuid = UUID(uuidString: text), uuid.uuidString.lowercased().utf8.elementsEqual(text.utf8)
        else { return nil }
        return uuidBytes(uuid)
    }

    static func uuidBytes(_ uuid: UUID) -> Data {
        withUnsafeBytes(of: uuid.uuid) { Data($0) }
    }

    static func uuidText(_ bytes: Data) -> String {
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        return "\(hex.prefix(8))-\(hex.dropFirst(8).prefix(4))-\(hex.dropFirst(12).prefix(4))-\(hex.dropFirst(16).prefix(4))-\(hex.dropFirst(20))"
    }
}

struct TwoByteFrameReader {
    private let data: Data
    private let invalid: any Error
    private var offset = 0
    var isAtEnd: Bool { offset == data.count }

    init(data: Data, invalid: any Error) {
        self.data = data
        self.invalid = invalid
    }

    mutating func next() throws -> Data {
        guard offset + 2 <= data.count else { throw invalid }
        let length = Int(data[offset]) << 8 | Int(data[offset + 1])
        offset += 2
        guard offset + length <= data.count else { throw invalid }
        defer { offset += length }
        return data.subdata(in: offset..<(offset + length))
    }
}
