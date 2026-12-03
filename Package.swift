// swift-tools-version: 6.2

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
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", .upToNextMajor(from: "5.2.0")),
    ],
    targets: [
        .target(
            name: "BrewMDMProtocol",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            ],
            path: "swift/Sources/BrewMDMProtocol"
        ),
        .target(
            name: "BrewMDMProtocolTestTrust",
            dependencies: [
                "BrewMDMProtocol",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            ],
            path: "swift/Sources/BrewMDMProtocolTestTrust"
        ),
        .testTarget(
            name: "BrewMDMProtocolTests",
            dependencies: ["BrewMDMProtocol", "BrewMDMProtocolTestTrust"],
            path: "swift/Tests/BrewMDMProtocolTests"
        ),
    ]
)
