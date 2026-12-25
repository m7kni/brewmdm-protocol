import BrewMDMProtocol
import Foundation
import XCTest

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class ManagedScriptProtocolTests: XCTestCase {
    private static let capabilities: Set<String> = ["managed-scripts-reader/v2"]
    private static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    private func json(_ path: String) throws -> Any {
        try JSONSerialization.jsonObject(
            with: Data(contentsOf: Self.root.appendingPathComponent(path)), options: [.fragmentsAllowed])
    }
    private func object(_ path: String) throws -> [String: Any] {
        try XCTUnwrap(json(path) as? [String: Any])
    }
    private func list(_ path: String) throws -> [[String: Any]] {
        try XCTUnwrap(json(path) as? [[String: Any]])
    }
    private func encode(_ value: Any) throws -> Data {
        try JSONSerialization.data(
            withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
    }
    private func accepts(_ action: () throws -> Void) -> Bool {
        do {
            try action()
            return true
        } catch { return false }
    }
    private func filler(_ size: Int) -> String {
        String(repeating: "é", count: size / 2) + String(repeating: "x", count: size % 2)
    }

    private func vector() throws -> [String: Any] {
        try object("vectors/valid/effective-policy-v6.json")
    }
    private func bundle() throws -> [String: Any] {
        try XCTUnwrap(vector()["bundle"] as? [String: Any])
    }
    private func issued() throws -> EffectivePolicyEnvelopeV6 {
        try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
            encode(bundle()), capabilities: Self.capabilities)
    }

    /// Recomputes the payload binding independently, so a refusal cannot come from a stale digest.
    private func rebind(_ bundle: [String: Any]) throws -> Data {
        var copy = bundle
        let payload = try encode(try XCTUnwrap(copy["payload"]))
        copy["canonicalPayloadSha256"] = DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            Data(SHA256.hash(data: payload)))
        copy["canonicalPayloadLength"] = payload.count
        return try encode(copy)
    }
    private func setPath(_ root: inout Any, _ path: [Any], _ value: Any?) {
        guard let step = path.first else {
            if let value { root = value }
            return
        }
        if let key = step as? String, var node = root as? [String: Any] {
            if path.count == 1 {
                node[key] = value
            } else {
                var child = node[key] as Any
                setPath(&child, Array(path.dropFirst()), value)
                node[key] = child
            }
            root = node
        } else if let index = step as? Int, var node = root as? [Any] {
            var child = node[index]
            setPath(&child, Array(path.dropFirst()), value)
            node[index] = child
            root = node
        }
    }
    private func present(_ value: Any?) -> Any? {
        value is NSNull ? nil : value
    }

    func testLimitsComeFromLimitsFile() throws {
        let defs = try XCTUnwrap(
            object("schema/managed-script-limits.v1.json")["$defs"] as? [String: Any])
        func number(_ definition: String, _ word: String) throws -> NSNumber {
            try XCTUnwrap((defs[definition] as? [String: Any])?[word] as? NSNumber)
        }
        typealias L = ManagedScriptLimitsV1
        let pairs: [(UInt64, String, String)] = [
            (L.adminScriptsPerPolicy, "adminCount", "maxContains"),
            (L.attributeScriptsPerPolicy, "attributeCount", "maxContains"),
            (L.adminBodyMinimumBytes, "adminBody", "minLength"),
            (L.adminBodyUTF8Bytes, "adminBody", "maxLength"),
            (L.attributeBodyMinimumBytes, "attributeBody", "minLength"),
            (L.attributeBodyUTF8Bytes, "attributeBody", "maxLength"),
            (L.adminTimeoutMillisecondsMinimum, "adminTimeoutMilliseconds", "minimum"),
            (L.adminTimeoutMillisecondsMaximum, "adminTimeoutMilliseconds", "maximum"),
            (L.attributeTimeoutMillisecondsMinimum, "attributeTimeoutMilliseconds", "minimum"),
            (L.attributeTimeoutMillisecondsMaximum, "attributeTimeoutMilliseconds", "maximum"),
            (L.adminOutputBytesPerStreamMinimum, "adminOutputBytesPerStream", "minimum"),
            (L.adminOutputBytesPerStreamMaximum, "adminOutputBytesPerStream", "maximum"),
            (L.attributeOutputBytesPerStreamMinimum, "attributeOutputBytesPerStream", "minimum"),
            (L.attributeOutputBytesPerStreamMaximum, "attributeOutputBytesPerStream", "maximum"),
            (L.adminOutputTextUTF8Bytes, "adminOutputText", "maxLength"),
            (L.attributeOutputTextUTF8Bytes, "attributeOutputText", "maxLength"),
            (L.adminIntervalSecondsMinimum, "adminIntervalSeconds", "minimum"),
            (L.adminIntervalSecondsMaximum, "adminIntervalSeconds", "maximum"),
            (L.attributeIntervalSecondsMinimum, "attributeIntervalSeconds", "minimum"),
            (L.attributeIntervalSecondsMaximum, "attributeIntervalSeconds", "maximum"),
            (L.adminResultIngressBytes, "adminResultIngressBytes", "maximum"),
            (L.attributeResultIngressBytes, "attributeResultIngressBytes", "maximum"),
            (L.durationMillisecondsMinimum, "durationMilliseconds", "minimum"),
            (L.durationMillisecondsMaximum, "durationMilliseconds", "maximum"),
            (L.exitCodeMinimum, "exitCode", "minimum"),
            (L.exitCodeMaximum, "exitCode", "maximum"),
            (L.signalMinimum, "signal", "minimum"),
            (L.signalMaximum, "signal", "maximum"),
            (L.attributeStringUTF8Bytes, "attributeString", "maxLength"),
        ]
        for (bound, definition, word) in pairs {
            XCTAssertEqual(bound, try number(definition, word).uint64Value, "\(definition).\(word)")
        }
        XCTAssertEqual(L.attributeIntegerMinimum, try number("attributeInteger", "minimum").int64Value)
        XCTAssertEqual(L.attributeIntegerMaximum, try number("attributeInteger", "maximum").int64Value)
    }

    func testSharedSignedVectorCanonicalisesFramesVerifiesAndRoundTrips() throws {
        let vector = try vector()
        let value = try issued()
        XCTAssertEqual(value.payload.managedScripts?.count, 3)
        XCTAssertEqual(value.payload.managedScripts?[2].executionContext, "signed-in-user")
        let canonical = try EffectivePolicyProtocolV6.canonicalEffectivePolicyPayloadV6(value.payload)
        XCTAssertEqual(
            String(decoding: canonical, as: UTF8.self), vector["canonicalPayload"] as? String)
        let signed = try EffectivePolicyProtocolV6.buildEffectivePolicySignedBytesV6(
            value, capabilities: Self.capabilities)
        let hex = signed.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, vector["signedBytesHex"] as? String)
        var frames: [String] = []
        var at = 0
        while at < signed.count {
            let length =
                Int(signed[signed.startIndex + at]) << 8 | Int(signed[signed.startIndex + at + 1])
            frames.append(
                signed[(signed.startIndex + at + 2)..<(signed.startIndex + at + 2 + length)].map {
                    String(format: "%02x", $0)
                }.joined())
            at += 2 + length
        }
        XCTAssertEqual(frames, vector["signatureFrames"] as? [String])
        XCTAssertTrue(
            try EffectivePolicyProtocolV6.verifyEffectivePolicyV6(
                value, publicKey: XCTUnwrap(vector["publicKey"] as? String),
                capabilities: Self.capabilities))
        let encoded = try EffectivePolicyProtocolV6.encodeEffectivePolicyV6(
            value, capabilities: Self.capabilities)
        XCTAssertNotNil(encoded.range(of: canonical))
        XCTAssertEqual(
            try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
                encoded, capabilities: Self.capabilities),
            value)
    }

    func testRequiresTheManagedScriptsV2ReaderCapability() throws {
        let value = try issued()
        let data = try encode(bundle())
        let refused: [Set<String>] = [
            [], ["managed-scripts-reader/v1"],
            ["managed-tap-trust-reader/v1", "version-ceilings-enforcement/v1"],
        ]
        for capabilities in refused {
            XCTAssertFalse(
                accepts {
                    _ = try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
                        data, capabilities: capabilities)
                })
            XCTAssertFalse(
                accepts {
                    _ = try EffectivePolicyProtocolV6.buildEffectivePolicySignedBytesV6(
                        value, capabilities: capabilities)
                })
        }
    }

    func testContextChangeBreaksBindingThenSignature() throws {
        let vector = try vector()
        let publicKey = try XCTUnwrap(vector["publicKey"] as? String)
        let control = try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
            rebind(bundle()), capabilities: Self.capabilities)
        XCTAssertTrue(
            try EffectivePolicyProtocolV6.verifyEffectivePolicyV6(
                control, publicKey: publicKey, capabilities: Self.capabilities))
        var changed: Any = try bundle()
        setPath(&changed, ["payload", "managedScripts", 2, "executionContext"], "coordinator-root")
        XCTAssertFalse(
            accepts {
                _ = try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
                    encode(changed), capabilities: Self.capabilities)
            })
        let rehashed = try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
            rebind(XCTUnwrap(changed as? [String: Any])), capabilities: Self.capabilities)
        XCTAssertFalse(
            try EffectivePolicyProtocolV6.verifyEffectivePolicyV6(
                rehashed, publicKey: publicKey, capabilities: Self.capabilities))
    }

    func testEverySharedInvalidEntryIsRefused() throws {
        let entries = try object("vectors/valid/managed-script-contexts-v2.json")
        let contexts = try list("vectors/invalid/managed-script-contexts-v2.json")
        let corpus = try object("vectors/invalid/managed-script-v1.json")
        let policy = try XCTUnwrap(corpus["policy"] as? [[String: Any]])
        XCTAssertFalse(contexts.isEmpty)
        XCTAssertFalse(policy.isEmpty)
        for c in contexts {
            var generic: Any = try bundle()
            let scriptId = try XCTUnwrap((entries[c["entry"] as! String] as? [String: Any])?["scriptId"])
            let scripts = try XCTUnwrap(
                ((generic as? [String: Any])?["payload"] as? [String: Any])?["managedScripts"]
                    as? [[String: Any]])
            let index = try XCTUnwrap(
                scripts.firstIndex { ($0["scriptId"] as? String) == (scriptId as? String) })
            setPath(
                &generic, ["payload", "managedScripts", index, c["key"] as! String], present(c["value"]))
            XCTAssertFalse(
                accepts {
                    _ = try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
                        rebind(XCTUnwrap(generic as? [String: Any])), capabilities: Self.capabilities)
                }, c["id"] as! String)
        }
        for c in policy {
            var generic: Any = try bundle()
            setPath(&generic, c["path"] as! [Any], present(c["value"]))
            XCTAssertFalse(
                accepts {
                    _ = try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
                        rebind(XCTUnwrap(generic as? [String: Any])), capabilities: Self.capabilities)
                }, c["id"] as! String)
        }
    }

    func testManagedScriptsApplyTheLimitsFileBounds() throws {
        let base = try XCTUnwrap(issued().payload.managedScripts)
        XCTAssertNoThrow(try validateManagedScriptsV2(base))
        func check(_ name: String, _ accept: Bool, _ change: (inout [ManagedScriptV2]) -> Void) {
            var entries = base
            change(&entries)
            XCTAssertEqual(accepts { try validateManagedScriptsV2(entries) }, accept, name)
        }
        typealias L = ManagedScriptLimitsV1
        let cases: [(Int, String, UInt64, [UInt64], [UInt64], [UInt64])] = [
            (
                0, "admin", L.adminBodyUTF8Bytes,
                [L.adminTimeoutMillisecondsMinimum, L.adminTimeoutMillisecondsMaximum],
                [L.adminOutputBytesPerStreamMinimum, L.adminOutputBytesPerStreamMaximum],
                [L.adminIntervalSecondsMinimum, L.adminIntervalSecondsMaximum]
            ),
            (
                1, "attribute", L.attributeBodyUTF8Bytes,
                [L.attributeTimeoutMillisecondsMinimum, L.attributeTimeoutMillisecondsMaximum],
                [L.attributeOutputBytesPerStreamMinimum, L.attributeOutputBytesPerStreamMaximum],
                [L.attributeIntervalSecondsMinimum, L.attributeIntervalSecondsMaximum]
            ),
        ]
        for (i, purpose, body, timeout, output, interval) in cases {
            check("\(purpose) body at limit", true) { $0[i].body = filler(Int(body)) }
            check("\(purpose) body over limit", false) { $0[i].body = filler(Int(body)) + "x" }
            check("\(purpose) empty body", false) { $0[i].body = "" }
            check("\(purpose) body with NUL", false) { $0[i].body = "a\u{0}b" }
            check("\(purpose) timeout minimum", true) { $0[i].runLimits.timeoutMilliseconds = timeout[0] }
            check("\(purpose) timeout maximum", true) { $0[i].runLimits.timeoutMilliseconds = timeout[1] }
            check("\(purpose) timeout under", false) {
                $0[i].runLimits.timeoutMilliseconds = timeout[0] - 1
            }
            check("\(purpose) timeout over", false) {
                $0[i].runLimits.timeoutMilliseconds = timeout[1] + 1
            }
            check("\(purpose) output minimum", true) { $0[i].runLimits.outputBytesPerStream = output[0] }
            check("\(purpose) output maximum", true) { $0[i].runLimits.outputBytesPerStream = output[1] }
            check("\(purpose) output under", false) {
                $0[i].runLimits.outputBytesPerStream = output[0] - 1
            }
            check("\(purpose) output over", false) {
                $0[i].runLimits.outputBytesPerStream = output[1] + 1
            }
            func recurring(_ seconds: UInt64) -> (inout [ManagedScriptV2]) -> Void {
                { $0[i].schedule = ManagedScriptScheduleV1(kind: "recurring", intervalSeconds: seconds) }
            }
            check("\(purpose) interval minimum", true, recurring(interval[0]))
            check("\(purpose) interval maximum", true, recurring(interval[1]))
            check("\(purpose) interval under", false, recurring(interval[0] - 1))
            check("\(purpose) interval over", false, recurring(interval[1] + 1))
            check("\(purpose) recurring without interval", false) {
                $0[i].schedule = ManagedScriptScheduleV1(kind: "recurring", intervalSeconds: nil)
            }
            check("\(purpose) once with interval", false) {
                $0[i].schedule = ManagedScriptScheduleV1(kind: "once", intervalSeconds: interval[0])
            }
            check("\(purpose) unknown interpreter", false) { $0[i].interpreter = "/fixture/interpreter" }
            check("\(purpose) zero revision", false) { $0[i].scriptRevision = 0 }
            check("\(purpose) lowercase hex script ID", true) {
                $0[i].scriptId = "1000000a-0000-4000-8000-000000000001"
                $0 = [$0[i]]
            }
            check("\(purpose) uppercase script ID", false) {
                $0[i].scriptId = "1000000A-0000-4000-8000-000000000001"
                $0 = [$0[i]]
            }
        }
        check("attribute entry with coordinator-root", false) {
            $0[1].executionContext = "coordinator-root"
        }
        check("administrator entry with the service account", false) {
            $0[0].executionContext = "daemon-non-root"
        }
        check("administrator entry with an attribute", false) { $0[0].attribute = $0[1].attribute }
        check("attribute entry without its attribute", false) { $0[1].attribute = nil }
        check("attribute entry with an unknown value type", false) {
            $0[1].attribute?.valueType = "number"
        }
        check("unsorted", false) { $0 = [$0[1], $0[0]] }
        check("duplicate script ID", false) { $0[1].scriptId = $0[0].scriptId }
        check("empty list", false) { $0 = [] }
        for (template, limit) in [(0, L.adminScriptsPerPolicy), (1, L.attributeScriptsPerPolicy)] {
            func many(_ count: UInt64) -> (inout [ManagedScriptV2]) -> Void {
                { entries in
                    let source = entries[template]
                    entries = (0..<count).map { n in
                        var entry = source
                        entry.scriptId = "50000000-0000-4000-8000-0000000000" + String(format: "%02x", n)
                        return entry
                    }
                }
            }
            check("\(base[template].purpose) count at limit", true, many(limit))
            check("\(base[template].purpose) count over limit", false, many(limit + 1))
        }
    }

    private func results() throws -> [String: [String: Any]] {
        let value = try issued()
        var records = try XCTUnwrap(
            json("vectors/valid/managed-script-result-v1.json") as? [String: [String: Any]])
        for name in records.keys {
            records[name]?["effectiveRevision"] = value.effectiveRevision
            for entry in value.payload.managedScripts ?? []
            where entry.scriptId == records[name]?["scriptId"] as? String {
                records[name]?["scriptRevision"] = entry.scriptRevision
            }
        }
        let observations = try XCTUnwrap(
            json("vectors/valid/managed-script-attribute-observations-v1.json") as? [String: [String: Any]])
        return records.merging(observations) { _, observation in observation }
    }
    private func decodeResult(_ record: [String: Any]) throws -> ManagedScriptResultV1 {
        try decodeManagedScriptResultV1(encode(record))
    }
    private func binds(_ record: [String: Any], _ policy: EffectivePolicyEnvelopeV6? = nil) throws
        -> Bool
    {
        let policy = try policy ?? issued()
        return accepts {
            try verifyManagedScriptResultBindingV1(
                decodeResult(record), authenticatedInstanceId: policy.instanceId,
                authenticatedDeviceId: policy.deviceId, issued: policy)
        }
    }

    func testSharedResultFixturesDecodeBindAndRoundTrip() throws {
        let policy = try issued()
        let records = try results()
        XCTAssertEqual(records.count, 6)
        for (name, record) in records {
            let result = try decodeResult(record)
            let startedAt = try XCTUnwrap(record["startedAt"] as? NSNumber).uint64Value
            XCTAssertEqual(result.startedAt, startedAt, name)
            let outcome = try XCTUnwrap(record["outcome"] as? [String: Any])
            XCTAssertEqual(result.outcome.kind, try XCTUnwrap(outcome["kind"] as? String), name)
            XCTAssertNoThrow(
                try verifyManagedScriptResultBindingV1(
                    result, authenticatedInstanceId: policy.instanceId,
                    authenticatedDeviceId: policy.deviceId, issued: policy), name)
            let encoded = try encodeManagedScriptResultV1(result)
            XCTAssertEqual(try decodeManagedScriptResultV1(encoded), result, name)
            if name == "refused" {
                let text = String(decoding: encoded, as: UTF8.self)
                XCTAssertTrue(text.contains("\"stdout\":null") && text.contains("\"stderr\":null"), text)
            }
        }
    }

    func testSchemaValidSubstitutionsFailAtBinding() throws {
        let policy = try issued()
        let corpus = try list("vectors/invalid/managed-script-result-binding-v1.json")
        XCTAssertFalse(corpus.isEmpty)
        for c in corpus {
            var record = try XCTUnwrap(results()[c["fixture"] as! String])
            record[c["key"] as! String] = c["value"]
            XCTAssertNoThrow(try decodeResult(record), c["id"] as! String)
            XCTAssertFalse(try binds(record), c["id"] as! String)
        }
        let admin = try decodeResult(XCTUnwrap(results()["admin"]))
        XCTAssertThrowsError(
            try verifyManagedScriptResultBindingV1(
                admin, authenticatedInstanceId: policy.instanceId,
                authenticatedDeviceId: "30000000-0000-4000-8000-000000000003", issued: policy))
        var later = policy
        later.effectiveRevision += 1
        XCTAssertThrowsError(
            try verifyManagedScriptResultBindingV1(
                admin, authenticatedInstanceId: policy.instanceId,
                authenticatedDeviceId: policy.deviceId, issued: later))
    }

    func testBothAdministratorContextsReportTheirOwnRefusalAndSelectNothing() throws {
        let policy = try issued()
        for entry in policy.payload.managedScripts ?? [] where entry.purpose == "admin" {
            let reason =
                entry.executionContext == "signed-in-user" ? "not-authorised" : "containment-unavailable"
            var record = try XCTUnwrap(results()["refused"])
            record["scriptId"] = entry.scriptId
            record["scriptRevision"] = entry.scriptRevision
            record["outcome"] = ["kind": "refused", "reason": reason]
            XCTAssertTrue(try binds(record), reason)
            record["executionContext"] = "daemon-non-root"
            XCTAssertFalse(accepts { _ = try decodeResult(record) }, "a result selected a context")
        }
    }

    func testEverySharedInvalidWireSpellingIsRefused() throws {
        let wire = try XCTUnwrap(
            object("vectors/invalid/managed-script-v1.json")["wire"] as? [[String: Any]])
        XCTAssertFalse(wire.isEmpty)
        for c in wire {
            let id = "\(c["target"] as! String) \(c["id"] as! String)"
            let control: Data
            let decode: (Data) throws -> Void
            if c["target"] as? String == "policy" {
                control = try encode(bundle())
                decode = {
                    _ = try EffectivePolicyProtocolV6.decodeEffectivePolicyV6(
                        $0, capabilities: Self.capabilities)
                }
            } else {
                control = try encode(XCTUnwrap(results()[c["fixture"] as! String]))
                decode = { _ = try decodeManagedScriptResultV1($0) }
            }
            XCTAssertTrue(accepts { try decode(control) }, "\(id) control")
            var text = String(decoding: control, as: UTF8.self)
            let from = c["from"] as! String
            XCTAssertEqual(text.components(separatedBy: from).count - 1, 1, "\(id) anchor")
            let range = try XCTUnwrap(text.range(of: from))
            text.replaceSubrange(range, with: c["to"] as! String)
            XCTAssertFalse(accepts { try decode(Data(text.utf8)) }, id)
        }
    }

    func testEverySharedInvalidResultIsRefused() throws {
        let corpus = try XCTUnwrap(
            object("vectors/invalid/managed-script-v1.json")["result"] as? [[String: Any]])
        XCTAssertFalse(corpus.isEmpty)
        for c in corpus {
            var record: Any = try XCTUnwrap(results()[c["fixture"] as! String])
            XCTAssertTrue(
                accepts { _ = try decodeResult(XCTUnwrap(record as? [String: Any])) },
                "\(c["id"] as! String) control")
            setPath(&record, c["path"] as! [Any], present(c["value"]))
            XCTAssertFalse(
                accepts { _ = try decodeResult(XCTUnwrap(record as? [String: Any])) }, c["id"] as! String)
        }
    }

    func testStreamCapsApplyOnDecodeAndTheSignedCapAtBinding() throws {
        let policy = try issued()
        typealias L = ManagedScriptLimitsV1
        for (fixture, cap) in [
            ("admin", L.adminOutputTextUTF8Bytes), ("attribute", L.attributeOutputTextUTF8Bytes),
        ] {
            let base = try XCTUnwrap(results()[fixture])
            let signed = try XCTUnwrap(
                policy.payload.managedScripts?.first { $0.scriptId == base["scriptId"] as? String }
            ).runLimits.outputBytesPerStream
            for stream in ["stdout", "stderr"] {
                var record = base
                record["attribute"] = nil
                func set(_ size: UInt64) {
                    record[stream] = ["maskedText": filler(Int(size)), "truncated": true] as [String: Any]
                }
                set(cap)
                XCTAssertTrue(accepts { _ = try decodeResult(record) }, "\(fixture) \(stream) at cap")
                set(cap + 1)
                XCTAssertFalse(accepts { _ = try decodeResult(record) }, "\(fixture) \(stream) over cap")
                set(signed)
                XCTAssertTrue(try binds(record), "\(fixture) \(stream) at signed cap")
                set(signed + 1)
                XCTAssertTrue(accepts { _ = try decodeResult(record) })
                XCTAssertFalse(try binds(record), "\(fixture) \(stream) over signed cap")
            }
        }
    }

    func testOriginalBytesAreBudgetedByPurpose() throws {
        typealias L = ManagedScriptLimitsV1
        for (fixture, ingress) in [
            ("admin", L.adminResultIngressBytes), ("attribute", L.attributeResultIngressBytes),
        ] {
            let raw = try encode(XCTUnwrap(results()[fixture]))
            var exact = raw
            exact.append(Data(repeating: 0x20, count: Int(ingress) - raw.count))
            XCTAssertTrue(accepts { _ = try decodeManagedScriptResultV1(exact) }, "\(fixture) at budget")
            var over = exact
            over.append(0x20)
            XCTAssertFalse(
                accepts { _ = try decodeManagedScriptResultV1(over) }, "\(fixture) over budget")
        }
    }

    func testOutcomeFormsAreClosed() throws {
        typealias L = ManagedScriptLimitsV1
        func build(_ mutate: (inout [String: Any]) -> Void, replacing: (String, String)? = nil) throws
            -> Data
        {
            var record = try XCTUnwrap(results()["admin"])
            mutate(&record)
            var text = String(decoding: try encode(record), as: UTF8.self)
            if let replacing {
                let range = try XCTUnwrap(text.range(of: replacing.0))
                text.replaceSubrange(range, with: replacing.1)
            }
            return Data(text.utf8)
        }
        func outcome(_ value: [String: Any]) -> (inout [String: Any]) -> Void {
            { $0["outcome"] = value }
        }
        let none: (inout [String: Any]) -> Void = { _ in }
        let cases: [(String, Bool, () throws -> Data)] = [
            (
                "duration at maximum", true,
                { try build { $0["durationMilliseconds"] = L.durationMillisecondsMaximum } }
            ),
            (
                "duration over maximum", false,
                { try build { $0["durationMilliseconds"] = L.durationMillisecondsMaximum + 1 } }
            ),
            (
                "exit code at maximum", true,
                { try build(outcome(["kind": "exited", "exitCode": L.exitCodeMaximum])) }
            ),
            (
                "exit code over maximum", false,
                { try build(outcome(["kind": "exited", "exitCode": L.exitCodeMaximum + 1])) }
            ),
            (
                "signal at minimum", true,
                { try build(outcome(["kind": "signalled", "signal": L.signalMinimum])) }
            ),
            (
                "signal at maximum", true,
                { try build(outcome(["kind": "signalled", "signal": L.signalMaximum])) }
            ),
            (
                "signal under minimum", false,
                { try build(outcome(["kind": "signalled", "signal": L.signalMinimum - 1])) }
            ),
            (
                "signal over maximum", false,
                { try build(outcome(["kind": "signalled", "signal": L.signalMaximum + 1])) }
            ),
            ("timed out", true, { try build(outcome(["kind": "timed-out"])) }),
            (
                "empty reason on an exit", false,
                { try build(outcome(["kind": "exited", "exitCode": 0, "reason": ""])) }
            ),
            (
                "exit code on a signal", false,
                { try build(outcome(["kind": "signalled", "signal": 9, "exitCode": 0])) }
            ),
            (
                "fractional exit code", false,
                { try build(none, replacing: ("\"exitCode\":0", "\"exitCode\":0.0")) }
            ),
            (
                "exponent exit code", false,
                { try build(none, replacing: ("\"exitCode\":0", "\"exitCode\":0e0")) }
            ),
            (
                "negative exit code", false,
                { try build(none, replacing: ("\"exitCode\":0", "\"exitCode\":-1")) }
            ),
            (
                "output unavailable with streams", false,
                { try build(outcome(["kind": "output-unavailable"])) }
            ),
            ("missing stream", false, { try build { $0["stderr"] = NSNull() } }),
            (
                "attribute on an administrator result", false,
                { try build { $0["attribute"] = ["unavailableReason": "unparseable"] } }
            ),
            (
                "differently cased member", false,
                {
                    try build {
                        $0["RunId"] = $0["runId"]
                        $0["runId"] = nil
                    }
                }
            ),
            (
                "duplicate member", false,
                {
                    try build(
                        none,
                        replacing: ("\"runId\"", "\"runId\":\"40000000-0000-4000-8000-000000000001\",\"runId\"")
                    )
                }
            ),
        ]
        for (name, accept, make) in cases {
            let data = try make()
            XCTAssertEqual(accepts { _ = try decodeManagedScriptResultV1(data) }, accept, name)
        }
    }

    func testAttributeValuesAreTypedAndPlainlySpelled() throws {
        let policy = try issued()
        var stringPolicy = policy
        stringPolicy.payload.managedScripts?[1].attribute?.valueType = "string"
        let marker = "__RAW__"
        func decode(_ valueType: String, _ value: Any, raw: String? = nil) throws
            -> ManagedScriptResultV1
        {
            var record = try XCTUnwrap(results()["attribute"])
            record["attribute"] =
                [
                    "definitionId": "20000000-0000-4000-8000-000000000001", "valueType": valueType,
                    "value": raw == nil ? value : marker,
                ] as [String: Any]
            var text = String(decoding: try encode(record), as: UTF8.self)
            if let raw { text = text.replacingOccurrences(of: "\"\(marker)\"", with: raw) }
            return try decodeManagedScriptResultV1(Data(text.utf8))
        }
        let limit = Int(ManagedScriptLimitsV1.attributeStringUTF8Bytes)
        let cases: [(String, String, Any, Bool, String?)] = [
            ("boolean", "boolean", true, true, nil),
            ("boolean as text", "boolean", "true", false, nil),
            ("null value", "boolean", NSNull(), false, nil),
            ("integer minimum", "integer", 0, true, "-9007199254740991"),
            ("integer maximum", "integer", 0, true, "9007199254740991"),
            ("integer under minimum", "integer", 0, false, "-9007199254740992"),
            ("integer over maximum", "integer", 0, false, "9007199254740992"),
            ("integer fraction", "integer", 0, false, "1.0"),
            ("integer exponent", "integer", 0, false, "1e3"),
            ("integer leading zero", "integer", 0, false, "01"),
            ("negative zero", "integer", 0, false, "-0"),
            ("date-time", "date-time", "2026-12-12T00:00:00Z", true, nil),
            ("date-time with offset", "date-time", "2026-12-12T00:00:00+00:00", false, nil),
            ("date-time out of range", "date-time", "2026-99-99T99:99:99Z", false, nil),
            ("date-time impossible day", "date-time", "2026-02-30T00:00:00Z", false, nil),
            ("date-time leap day", "date-time", "2028-02-29T23:59:59Z", true, nil),
            ("string at byte limit", "string", filler(limit), true, nil),
            ("string over byte limit", "string", filler(limit) + "x", false, nil),
            ("string with tab and newline", "string", "a\tb\nc", true, nil),
            ("string with control character", "string", "a\u{1}b", false, nil),
            ("string with replacement character", "string", "a\u{fffd}b", false, nil),
            ("string with C1 control", "string", "a\u{85}b", false, nil),
            ("object value", "string", ["body": "inert fixture"], false, nil),
        ]
        for (name, valueType, value, accept, raw) in cases {
            let result = try? decode(valueType, value, raw: raw)
            XCTAssertEqual(result != nil, accept, name)
            if let result, valueType == "string" {
                XCTAssertNoThrow(
                    try verifyManagedScriptResultBindingV1(
                        result, authenticatedInstanceId: policy.instanceId,
                        authenticatedDeviceId: policy.deviceId, issued: stringPolicy), name)
            }
        }
        var unavailable = try XCTUnwrap(results()["attribute"])
        unavailable["attribute"] = ["unavailableReason": "dropped-for-size"]
        XCTAssertTrue(try binds(unavailable))
        unavailable["attribute"] = ["unavailableReason": "dropped-for-size", "definitionId": ""]
        XCTAssertFalse(accepts { _ = try decodeResult(unavailable) })
    }
}
