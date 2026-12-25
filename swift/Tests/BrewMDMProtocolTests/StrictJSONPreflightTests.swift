import Foundation
import XCTest

@testable import BrewMDMProtocol

final class StrictJSONPreflightTests: XCTestCase {
    func testStringRulesAreOptIn() {
        let unpairedSurrogates = [
            #"["\ud800"]"#, #"["\ud800x"]"#, #"["\ud800\u0061"]"#, #"["\ud800\ud800"]"#,
            #"["\udc00"]"#, #"{"\ud800":1}"#,
        ]
        let noncharacters = [
            #"["\ufdd0"]"#, #"["\ufdef"]"#, #"["\ufffe"]"#, #"["\uffff"]"#, #"["\ud83f\udffe"]"#,
        ]
        let escapedNames = [#"{"\u0061":1}"#, #"{"\n":1}"#]
        let cases: [(StrictJSONPreflight.StringRules, [String])] = [
            (.pairedSurrogates, unpairedSurrogates),
            (.noNoncharacterEscapes, noncharacters),
            (.plainMemberNames, escapedNames),
        ]
        for (rule, documents) in cases {
            for raw in documents {
                XCTAssertNil(preflightCode(raw, []), raw)
                XCTAssertEqual(preflightCode(raw, rule), .invalidJSON, raw)
            }
        }
    }

    func testStringRulesAcceptOrdinaryStrings() {
        let every: StrictJSONPreflight.StringRules = [.pairedSurrogates, .noNoncharacterEscapes, .plainMemberNames]
        for raw in [
            #"{"a":"\u0061\ud83d\ude00"}"#, #"{"a":"\\ud800"}"#, #"["\ufdcf\ufdf0\ufffd"]"#,
            #"{"a":"\"\\\/\b\f\n\r\t"}"#,
        ] {
            XCTAssertNil(preflightCode(raw, every), raw)
        }
    }

    func testDecodersKeepTheirOwnErrorsAndRules() {
        let authentication: (Data) throws -> Any = { try DeviceAuthenticationProtocolV1.decodeEnrollmentTransport($0) }
        let authenticationV2: (Data) throws -> Any = { try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport($0) }
        let lifecycle: (Data) throws -> Any = { try DeviceLifecycleProtocolV1.decodeRotationTransport($0) }
        let policy: (Data) throws -> Any = { try EffectivePolicyProtocolV2.decodePayload(from: $0) }

        for decode in [authentication, authenticationV2, lifecycle, policy] {
            XCTAssertEqual(decoderCode(#"{"a":1,"a":2}"#, decode), "duplicate-key")
            XCTAssertEqual(decoderCode(#"{"a":"\ud800"}"#, decode), "invalid-json")
            XCTAssertEqual(decoderCode("\u{FEFF}{}", decode), "invalid-json")
            XCTAssertEqual(decoderCode(#"{"a":1"#, decode), "invalid-json")
            XCTAssertEqual(decoderCode(String(repeating: "[", count: 64), decode), "limit-exceeded")
        }
        // Only these two transports require canonical unsigned integers.
        for decode in [authenticationV2, policy] {
            XCTAssertEqual(decoderCode(#"{"a":1.5}"#, decode), "invalid-json")
            XCTAssertEqual(decoderCode(#"{"a":-1}"#, decode), "invalid-json")
        }
        for decode in [authentication, lifecycle] {
            XCTAssertEqual(decoderCode(#"{"a":1.5}"#, decode), "invalid-transport")
        }
        // Only the policy requires plain member names and refuses noncharacter escapes.
        XCTAssertEqual(decoderCode(#"{"\u0061":1}"#, policy), "invalid-json")
        XCTAssertEqual(decoderCode(#"{"a":"\ufffe"}"#, policy), "invalid-json")
        for decode in [authentication, authenticationV2, lifecycle] {
            XCTAssertEqual(decoderCode(#"{"\u0061":1}"#, decode), "invalid-transport")
        }
    }

    private func preflightCode(
        _ raw: String, _ rules: StrictJSONPreflight.StringRules
    ) -> HomebrewInventoryProtocolError.Code? {
        let data = Data(raw.utf8)
        do {
            try StrictJSONPreflight.validate(data, maximumBytes: data.count, stringRules: rules)
            return nil
        } catch {
            return (error as? HomebrewInventoryProtocolError)?.code
        }
    }

    private func decoderCode(_ raw: String, _ decode: (Data) throws -> Any) -> String? {
        do {
            _ = try decode(Data(raw.utf8))
            return nil
        } catch let error as DeviceAuthenticationProtocolError {
            return error.rawValue
        } catch let error as DeviceLifecycleProtocolError {
            return error.rawValue
        } catch let error as EffectivePolicyProtocolError {
            return error.rawValue
        } catch {
            return "unexpected error: \(error)"
        }
    }
}
