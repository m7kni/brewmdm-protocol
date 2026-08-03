// swift-tools-version: 6.1

import PackageDescription

let package = Package(
    name: "BrewMDMProtocol",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(name: "BrewMDMProtocol", targets: ["BrewMDMProtocol"]),
    ],
    targets: [
        .target(
            name: "BrewMDMProtocol",
            path: "swift/Sources/BrewMDMProtocol"
        ),
        .testTarget(
            name: "BrewMDMProtocolTests",
            dependencies: ["BrewMDMProtocol"],
            path: "swift/Tests/BrewMDMProtocolTests"
        ),
    ]
)
