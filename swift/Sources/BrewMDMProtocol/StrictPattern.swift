import Foundation

private final class StrictPatternCache: @unchecked Sendable {
    private let lock = NSLock()
    private var expressions: [String: NSRegularExpression] = [:]

    func expression(for pattern: String) -> NSRegularExpression? {
        lock.lock()
        defer { lock.unlock() }
        if let cached = expressions[pattern] { return cached }
        guard let compiled = try? NSRegularExpression(pattern: "\\A(?:" + pattern + ")\\z") else { return nil }
        expressions[pattern] = compiled
        return compiled
    }
}

private let strictPatternCache = StrictPatternCache()

/// True only when `pattern` matches all of `value`. ICU's `$` also matches before a final line
/// terminator, so decoders must never test `range(of:options: .regularExpression) != nil`.
func fullyMatches(_ value: String, _ pattern: String) -> Bool {
    guard let expression = strictPatternCache.expression(for: pattern) else { return false }
    return expression.firstMatch(in: value, range: NSRange(value.startIndex..<value.endIndex, in: value)) != nil
}
