import Foundation
import XCTest

@testable import BrewMDMProtocol

final class AgentDiagnosticsProtocolTests: XCTestCase {
    private let issuedAt: UInt64 = 1_786_365_086

    private func configuration(
        levels: AgentDiagnosticsLevelsV1 = AgentDiagnosticsLevelsV1(
            daemon: .debug,
            containment: .info,
            rootHelper: .error
        ),
        expiresAt: UInt64? = nil
    ) -> AgentDiagnosticsConfigurationV1 {
        AgentDiagnosticsConfigurationV1(
            schemaId: AgentDiagnosticsConfigurationV1Constants.schemaId,
            protocolVersion: AgentDiagnosticsConfigurationV1Constants.protocolVersion,
            levels: levels,
            issuedAt: issuedAt,
            expiresAt: expiresAt
                ?? issuedAt + UInt64(AgentDiagnosticsLimitsV1.maximumRaisedLevelSeconds)
        )
    }

    func testRoundTripsALiveConfiguration() throws {
        let value = configuration()
        let decoded = try AgentDiagnosticsProtocolV1.decodeConfiguration(JSONEncoder().encode(value))
        XCTAssertEqual(decoded, value)
    }

    func testVocabularyIsExactlyBrewMDMEndpointLogLevel() throws {
        // No `warn`: a level no record can ever be emitted at would be a
        // vocabulary value that lies about the system.
        XCTAssertEqual(AgentDiagnosticsLevelV1.allCases.map(\.rawValue), ["error", "info", "debug"])
        XCTAssertEqual(AgentDiagnosticsLevelV1.fallback, .info)
        XCTAssertEqual(
            AgentDiagnosticsLevelsV1.fallback,
            AgentDiagnosticsLevelsV1(daemon: .info, containment: .info, rootHelper: .info)
        )
        let raw =
            "{\"schemaId\":\"\(AgentDiagnosticsConfigurationV1Constants.schemaId)\",\"protocolVersion\":1,\"levels\":{\"daemon\":\"warn\",\"containment\":\"info\",\"rootHelper\":\"info\"},\"issuedAt\":\(issuedAt),\"expiresAt\":\(issuedAt + 60)}"
        XCTAssertThrowsError(try AgentDiagnosticsProtocolV1.decodeConfiguration(Data(raw.utf8)))
    }

    func testAlwaysExpiresAndNeverBeyondTheCeiling() throws {
        // A document with no upper bound on its validity is how a Mac someone
        // forgot about stays at debug forever, so the endpoint enforces the
        // ceiling itself rather than trusting the control plane to.
        let beyond = configuration(
            expiresAt: issuedAt + UInt64(AgentDiagnosticsLimitsV1.maximumRaisedLevelSeconds) + 1
        )
        XCTAssertFalse(AgentDiagnosticsProtocolV1.valid(beyond))
        XCTAssertThrowsError(
            try AgentDiagnosticsProtocolV1.decodeConfiguration(JSONEncoder().encode(beyond))
        )
        XCTAssertThrowsError(
            try AgentDiagnosticsProtocolV1.decodeConfiguration(
                JSONEncoder().encode(configuration(expiresAt: issuedAt))
            )
        )

        let value = configuration()
        XCTAssertFalse(AgentDiagnosticsProtocolV1.expired(value, now: value.expiresAt - 1))
        XCTAssertTrue(AgentDiagnosticsProtocolV1.expired(value, now: value.expiresAt))
        // Expiry is not an error; it falls back to the quiet default.
        XCTAssertEqual(
            AgentDiagnosticsProtocolV1.effectiveLevels(value, now: value.expiresAt),
            .fallback
        )
        XCTAssertEqual(
            AgentDiagnosticsProtocolV1.effectiveLevels(value, now: value.expiresAt - 1),
            value.levels
        )
    }

    func testRefusesAnythingTheClosedShapeDoesNotName() throws {
        let schemaId = AgentDiagnosticsConfigurationV1Constants.schemaId
        let levels = "{\"daemon\":\"info\",\"containment\":\"info\",\"rootHelper\":\"info\"}"
        for raw in [
            // An administrator contact on an unsigned document would be a phishing
            // surface; it belongs in signed policy or nowhere. See macos-agent#22.
            "{\"schemaId\":\"\(schemaId)\",\"protocolVersion\":1,\"levels\":\(levels),\"issuedAt\":\(issuedAt),\"expiresAt\":\(issuedAt + 60),\"administratorContact\":\"it@example.test\"}",
            "{\"schemaId\":\"urn:brewmdm:protocol:other:v1\",\"protocolVersion\":1,\"levels\":\(levels),\"issuedAt\":\(issuedAt),\"expiresAt\":\(issuedAt + 60)}",
            "{\"schemaId\":\"\(schemaId)\",\"protocolVersion\":2,\"levels\":\(levels),\"issuedAt\":\(issuedAt),\"expiresAt\":\(issuedAt + 60)}",
            "{\"schemaId\":\"\(schemaId)\",\"protocolVersion\":1,\"levels\":{\"daemon\":\"info\",\"containment\":\"info\"},\"issuedAt\":\(issuedAt),\"expiresAt\":\(issuedAt + 60)}",
            "{\"schemaId\":\"\(schemaId)\",\"protocolVersion\":1,\"levels\":\(levels),\"issuedAt\":\(issuedAt)}",
            "not json",
        ] {
            XCTAssertThrowsError(
                try AgentDiagnosticsProtocolV1.decodeConfiguration(Data(raw.utf8)),
                raw
            )
        }
    }

    func testRefusesABodyOverTheIngressCeiling() {
        let oversized = Data(
            repeating: 0x20,
            count: Int(AgentDiagnosticsLimitsV1.outerIngressBytes) + 1
        )
        XCTAssertThrowsError(try AgentDiagnosticsProtocolV1.decodeConfiguration(oversized))
    }

    func testStrictIntegerTokensDistinguishBooleanAndNumber() throws {
        let schemaId = AgentDiagnosticsConfigurationV1Constants.schemaId
        let levels = #"{"daemon":"info","containment":"info","rootHelper":"info"}"#
        func body(protocolVersion: String = "1", issuedAt: String = "1") -> Data {
            Data(
                "{\"schemaId\":\"\(schemaId)\",\"protocolVersion\":\(protocolVersion),\"levels\":\(levels),\"issuedAt\":\(issuedAt),\"expiresAt\":2}".utf8
            )
        }

        XCTAssertNoThrow(try AgentDiagnosticsProtocolV1.decodeConfiguration(body()))
        XCTAssertThrowsError(
            try AgentDiagnosticsProtocolV1.decodeConfiguration(body(protocolVersion: "true"))
        )
        XCTAssertThrowsError(
            try AgentDiagnosticsProtocolV1.decodeConfiguration(body(issuedAt: "true"))
        )
        XCTAssertThrowsError(
            try AgentDiagnosticsProtocolV1.decodeConfiguration(body(issuedAt: "1.0"))
        )
        XCTAssertThrowsError(
            try AgentDiagnosticsProtocolV1.decodeConfiguration(body(issuedAt: "1e0"))
        )
    }
}
