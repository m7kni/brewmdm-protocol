// swift-tools-version: 6.1

import PackageDescription

let package = Package(
    name: "BrewMDMProtocol",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(name: "BrewMDMProtocol", targets: ["BrewMDMProtocol"]),
        .library(name: "BrewMDMProtocolTestTrust", targets: ["BrewMDMProtocolTestTrust"]),
    ],
    targets: [
        .target(
            name: "BrewMDMProtocol",
            path: "swift/Sources/BrewMDMProtocol"
        ),
        .target(
            name: "BrewMDMProtocolTestTrust",
            dependencies: ["BrewMDMProtocol"],
            path: "swift/Sources/BrewMDMProtocolTestTrust"
        ),
        .testTarget(
            name: "BrewMDMProtocolTests",
            dependencies: ["BrewMDMProtocol", "BrewMDMProtocolTestTrust"],
            path: "swift/Tests/BrewMDMProtocolTests"
        ),
    ]
)
